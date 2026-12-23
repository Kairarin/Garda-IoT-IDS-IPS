#!/usr/bin/env python3
"""
GARDA-IoT · klien rumah (lalu lintas SAH) untuk dataset v2.

Tanpa klien sah, packet_rate ESP32 saat normal selalu 0, sehingga deteksi DoS
menjadi masalah yang terlalu mudah (cukup "ada request = serangan"). Klien ini
meniru pemakaian wajar sebuah perangkat IoT rumah, dengan pola yang tercatat:

  poll      aplikasi rumah menanyakan status perangkat. Jeda acak eksponensial,
            rata-rata 8 s (06.00-23.00) atau 45 s (malam).
  session   pengguna membuka aplikasi: datang acak (Poisson) 4x/jam siang,
            0,5x/jam malam; lama 20-180 s; request tiap ~1,5 s, kadang
            "muat halaman" 3-8 request beruntun (jeda 50-200 ms).
  refresh   beberapa perangkat menyegarkan bersamaan: 1x/jam siang (jarang di
            malam hari); 10-40 request dalam 2-6 s (puncak ~5-15 req/s).

Ini BUKAN data buatan: ESP32 tetap mengukur lalu lintas yang benar-benar
terjadi. Pola ini sejalan dengan cara dataset IDS umum (mis. B-Profile pada
CIC-IDS2017) membangkitkan lalu lintas latar yang sah. Bilangan acaknya memakai
seed per hari (YYYYMMDD) sehingga jadwal dapat diulang, dan setiap request
dicatat (waktu, profil, latensi, status) ke JSONL. Catatan ini juga menjadi
ukuran KETERSEDIAAN layanan bagi klien sah selama serangan.

Pengaman: maksimal --max-rps request per detik (bawaan 20), timeout 3 s.
Jalankan di namespace ids-benign (lihat deploy/systemd/garda-benign.service).
Hanya pustaka standar.
"""
from __future__ import annotations

import argparse
import heapq
import http.client
import json
import os
import random
import signal
import socket
import sys
import time
from datetime import datetime
from urllib.parse import urlparse

DAY_START, DAY_END = 6, 23   # jam "siang" lokal (06.00-23.00)

PROFILES = {
    "poll": {"mean_gap_day": 8.0, "mean_gap_night": 45.0},
    "session": {"per_hour_day": 4.0, "per_hour_night": 0.5, "dur_s": (20.0, 180.0),
                "mean_gap": 1.5, "page_load_prob": 0.25, "page_load_n": (3, 8), "page_load_gap": (0.05, 0.2)},
    "refresh": {"per_hour_day": 1.0, "per_hour_night": 0.1, "n": (10, 40), "span_s": (2.0, 6.0)},
}


def is_day(ts: float) -> bool:
    h = datetime.fromtimestamp(ts).hour
    return DAY_START <= h < DAY_END


class Planner:
    """Membangkitkan jadwal request (waktu, profil) secara deterministik per hari."""

    def __init__(self, seed_day: str, start: float):
        self.rng = random.Random(int(seed_day))
        self.queue: list[tuple[float, str]] = []
        self.next_poll = start + self.rng.expovariate(1 / 5.0)
        self.next_session = start + self._gap_events("session", start)
        self.next_refresh = start + self._gap_events("refresh", start)

    def _gap_events(self, prof: str, ts: float) -> float:
        p = PROFILES[prof]
        rate = (p["per_hour_day"] if is_day(ts) else p["per_hour_night"]) / 3600.0
        return self.rng.expovariate(rate)

    def _expand_session(self, t0: float) -> None:
        p = PROFILES["session"]
        dur = self.rng.uniform(*p["dur_s"])
        t = t0
        while t < t0 + dur:
            if self.rng.random() < p["page_load_prob"]:
                for _ in range(self.rng.randint(*p["page_load_n"])):
                    heapq.heappush(self.queue, (t, "session"))
                    t += self.rng.uniform(*p["page_load_gap"])
            else:
                heapq.heappush(self.queue, (t, "session"))
            t += self.rng.expovariate(1 / p["mean_gap"])

    def _expand_refresh(self, t0: float) -> None:
        p = PROFILES["refresh"]
        n = self.rng.randint(*p["n"])
        span = self.rng.uniform(*p["span_s"])
        for _ in range(n):
            heapq.heappush(self.queue, (t0 + self.rng.uniform(0, span), "refresh"))

    def next(self) -> tuple[float, str]:
        while True:
            soonest = min(self.next_poll, self.next_session, self.next_refresh,
                          self.queue[0][0] if self.queue else float("inf"))
            if self.queue and self.queue[0][0] <= soonest:
                return heapq.heappop(self.queue)
            if soonest == self.next_poll:
                t = self.next_poll
                p = PROFILES["poll"]
                self.next_poll = t + self.rng.expovariate(1 / (p["mean_gap_day"] if is_day(t) else p["mean_gap_night"]))
                return t, "poll"
            if soonest == self.next_session:
                t = self.next_session
                self._expand_session(t)
                self.next_session = t + self._gap_events("session", t)
                continue
            t = self.next_refresh
            self._expand_refresh(t)
            self.next_refresh = t + self._gap_events("refresh", t)


def do_request(host: str, port: int, path: str, timeout: float) -> tuple[int | None, float, str | None]:
    t0 = time.monotonic()
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "garda-home-app/1.0", "Connection": "close"})
        resp = conn.getresponse()
        resp.read(256)
        return resp.status, (time.monotonic() - t0) * 1000.0, None
    except (socket.timeout, TimeoutError):
        return None, (time.monotonic() - t0) * 1000.0, "timeout"
    except OSError as e:
        return None, (time.monotonic() - t0) * 1000.0, type(e).__name__
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="GARDA-IoT klien rumah (lalu lintas sah)")
    ap.add_argument("--target", default=os.environ.get("GARDA_BENIGN_TARGET", "http://10.77.0.76/ping"))
    ap.add_argument("--log", default="/var/log/garda-iot/benign.jsonl")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--max-rps", type=float, default=20.0)
    ap.add_argument("--plan", type=float, default=0.0,
                    help="hanya cetak jadwal N detik ke depan (tanpa request), lalu keluar")
    args = ap.parse_args()

    u = urlparse(args.target)
    host, port, path = u.hostname, u.port or 80, u.path or "/"
    day = datetime.now().strftime("%Y%m%d")
    planner = Planner(day, time.time())

    if args.plan > 0:
        end = time.time() + args.plan
        counts: dict[str, int] = {}
        per_sec: dict[int, int] = {}
        while True:
            t, prof = planner.next()
            if t > end:
                break
            counts[prof] = counts.get(prof, 0) + 1
            per_sec[int(t)] = per_sec.get(int(t), 0) + 1
        print(json.dumps({"seed_day": day, "seconds": args.plan, "requests": counts,
                          "total": sum(counts.values()),
                          "max_req_per_second": max(per_sec.values()) if per_sec else 0}, indent=1))
        return 0

    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    min_gap = 1.0 / max(0.1, args.max_rps)
    last_sent = 0.0
    log = open(args.log, "a", encoding="utf-8", buffering=1)
    log.write(json.dumps({"ts": round(time.time(), 3), "event": "start", "seed_day": day, "target": args.target,
                          "profiles": PROFILES, "max_rps": args.max_rps}) + "\n")
    try:
        while not stop["flag"]:
            if datetime.now().strftime("%Y%m%d") != day:      # hari baru -> seed baru
                day = datetime.now().strftime("%Y%m%d")
                planner = Planner(day, time.time())
                log.write(json.dumps({"ts": round(time.time(), 3), "event": "new_day", "seed_day": day}) + "\n")
            t, prof = planner.next()
            while not stop["flag"]:
                wait = max(t - time.time(), last_sent + min_gap - time.monotonic())
                if wait <= 0:
                    break
                time.sleep(min(wait, 1.0))
            if stop["flag"]:
                break
            if time.time() - t > 30:          # jadwal tertinggal jauh (mis. sistem sibuk): lewati
                continue
            last_sent = time.monotonic()
            status, ms, err = do_request(host, port, path, args.timeout)
            log.write(json.dumps({"ts": round(time.time(), 3), "profile": prof, "status": status,
                                  "latency_ms": round(ms, 1), "error": err}) + "\n")
    finally:
        log.write(json.dumps({"ts": round(time.time(), 3), "event": "stop"}) + "\n")
        log.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
