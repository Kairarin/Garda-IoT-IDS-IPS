"""
GARDA-IoT · akuntansi lalu lintas di gerbang (dataset v2).

Raspberry Pi menjadi access point khusus ESP32, sehingga semua lalu lintas ke
ESP32 melewati Pi. Table nftables ``inet garda_gw`` (deploy/nftables/
garda_gw.nft.template) hanya MENGHITUNG paket; modul ini membacanya tiap
~1 detik dan mengubahnya menjadi laju per detik:

  gw_pps          paket/detik menuju ESP32 (beban yang ditawarkan, sebelum IPS)
  gw_kbps         kilobyte/detik menuju ESP32
  gw_syn_ps       SYN murni/detik (awal koneksi TCP)
  gw_newconn_ps   koneksi baru/detik menurut conntrack
  gw_resp_pps     paket/detik balasan dari web server ESP32
  gw_rst_ps       RST/detik dari ESP32 (koneksi ditolak/diputus)
  gw_flows        koneksi TCP aktif 15 detik terakhir (indikator slowloris)
  gw_srcs         IP sumber yang mengirim paket pada interval terakhir
  gw_top_src      IP sumber paling aktif pada interval terakhir
  gw_top_src_pps  paket/detik dari IP itu

Semua nilai berasal dari counter kernel (hasil ukur), tidak ada angka acak.
Bila table tidak ada atau nft gagal dibaca, ``snapshot()`` mengembalikan None
untuk setiap kolom (``gw_ok`` = False) dan server tetap berjalan seperti biasa.
Modul hanya memakai pustaka standar.
"""
from __future__ import annotations

import json
import subprocess
import threading
import time
from typing import Any, Callable

FIELDS = (
    "gw_pps", "gw_kbps", "gw_syn_ps", "gw_newconn_ps", "gw_resp_pps",
    "gw_rst_ps", "gw_flows", "gw_srcs", "gw_top_src", "gw_top_src_pps",
)
_RULES = ("gw_to_esp", "gw_syn", "gw_newconn", "gw_from_esp", "gw_rst_from_esp")


def parse_table(doc: dict) -> tuple[dict[str, tuple[int, int]], dict[str, int], int]:
    """JSON ``nft -j list table inet garda_gw`` -> (counter aturan, paket per
    sumber, jumlah flow aktif)."""
    rules: dict[str, tuple[int, int]] = {}
    srcs: dict[str, int] = {}
    flows = 0
    for item in doc.get("nftables", []):
        rule = item.get("rule")
        if rule:
            name = rule.get("comment")
            if name in _RULES:
                for expr in rule.get("expr", []):
                    c = expr.get("counter") if isinstance(expr, dict) else None
                    if isinstance(c, dict):
                        p, b = rules.get(name, (0, 0))
                        rules[name] = (p + int(c.get("packets", 0)), b + int(c.get("bytes", 0)))
            continue
        s = item.get("set")
        if not s:
            continue
        elems = s.get("elem") or []
        if s.get("name") == "flows":
            flows = len(elems)
        elif s.get("name") == "srcs":
            for e in elems:
                body = e.get("elem", e) if isinstance(e, dict) else {"val": e}
                val = body.get("val") if isinstance(body, dict) else body
                cnt = body.get("counter", {}) if isinstance(body, dict) else {}
                if isinstance(val, str):
                    srcs[val] = int(cnt.get("packets", 0))
    return rules, srcs, flows


def _nft_reader(family: str, table: str) -> Callable[[], dict | None]:
    def run() -> dict | None:
        try:
            r = subprocess.run(
                ["/usr/bin/sudo", "-n", "/usr/sbin/nft", "-j", "list", "table", family, table],
                capture_output=True, text=True, timeout=3, check=False,
            )
            if r.returncode != 0:
                return None
            return json.loads(r.stdout)
        except Exception:
            return None
    return run


class GatewayMeter:
    def __init__(self, enabled: bool = True, interval: float = 1.0,
                 reader: Callable[[], dict | None] | None = None,
                 family: str = "inet", table: str = "garda_gw",
                 stale_seconds: float = 5.0, clock: Callable[[], float] = time.monotonic):
        self.enabled = bool(enabled)
        self.interval = max(0.25, float(interval))
        self.reader = reader or _nft_reader(family, table)
        self.stale_seconds = float(stale_seconds)
        self.clock = clock
        self._lock = threading.Lock()
        self._prev: tuple[float, dict, dict] | None = None
        self._snap: dict[str, Any] = {}
        self._snap_at = 0.0
        self._errors = 0
        self._thread: threading.Thread | None = None

    # -- pengukuran ---------------------------------------------------------
    def sample(self) -> bool:
        doc = self.reader()
        now = self.clock()
        if doc is None:
            with self._lock:
                self._errors += 1
                self._prev = None
            return False
        rules, srcs, flows = parse_table(doc)
        with self._lock:
            prev = self._prev
            self._prev = (now, rules, srcs)
            if prev is None:
                return True
            t0, r0, s0 = prev
            dt = max(1e-3, now - t0)

            def rate(name: str, idx: int = 0) -> float:
                a = rules.get(name, (0, 0))[idx]
                b = r0.get(name, (0, 0))[idx]
                d = a - b if a >= b else a          # table dimuat ulang -> counter reset
                return d / dt

            per_src = {}
            for ip, pk in srcs.items():
                before = s0.get(ip, 0)
                d = pk - before if pk >= before else pk
                if d > 0:
                    per_src[ip] = d / dt
            top = max(per_src.items(), key=lambda kv: kv[1]) if per_src else (None, 0.0)
            self._snap = {
                "gw_pps": round(rate("gw_to_esp"), 2),
                "gw_kbps": round(rate("gw_to_esp", 1) / 1000.0, 3),
                "gw_syn_ps": round(rate("gw_syn"), 2),
                "gw_newconn_ps": round(rate("gw_newconn"), 2),
                "gw_resp_pps": round(rate("gw_from_esp"), 2),
                "gw_rst_ps": round(rate("gw_rst_from_esp"), 2),
                "gw_flows": int(flows),
                "gw_srcs": len(per_src),
                "gw_top_src": top[0],
                "gw_top_src_pps": round(top[1], 2),
            }
            self._snap_at = now
        return True

    def snapshot(self) -> dict[str, Any]:
        """Nilai terakhir; semua None bila tidak tersedia atau basi."""
        with self._lock:
            fresh = bool(self._snap) and self.clock() - self._snap_at <= self.stale_seconds
            out = dict(self._snap) if fresh else {k: None for k in FIELDS}
            out["gw_ok"] = fresh
            return out

    def status(self) -> dict[str, Any]:
        s = self.snapshot()
        with self._lock:
            s["gw_read_errors"] = self._errors
            s["gw_enabled"] = self.enabled
        return s

    # -- thread -------------------------------------------------------------
    def _loop(self) -> None:
        while True:
            try:
                self.sample()
            except Exception:
                with self._lock:
                    self._errors += 1
            time.sleep(self.interval)

    def start(self) -> "GatewayMeter":
        if self.enabled and self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="gateway-meter", daemon=True)
            self._thread.start()
        return self
