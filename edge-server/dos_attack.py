"""
DoS Attacker v9.0 — Registered HTTP Multi-Thread Test (dengan label otomatis)
=============================================================================
Perubahan dari v8.0:
- Memanggil /setlabel "dos" saat serangan mulai dan "normal" saat selesai
  (juga ketika CTRL+C), lengkap dengan run_id dan skenario. Ini memperbaiki
  temuan L2: dataset sebelumnya berlabel "normal" semua.
- Parameter bisa diatur dari command line (durasi, thread, jeda, mode
  putus-sambung/pulse) tanpa mengedit file.
- Registrasi diulang otomatis sebelum TTL habis untuk pengujian panjang.
- Ringkasan setiap pengujian disimpan ke runs/<run_id>.json.

Default tetap sama dengan v8.0: 15 thread, jeda 10 ms, 80 detik.

Contoh:
  sudo ip netns exec ids-attacker venv/bin/python dos_attack.py
  sudo ip netns exec ids-attacker venv/bin/python dos_attack.py --duration 120 --pulse 15:10
  sudo ip netns exec ids-attacker venv/bin/python dos_attack.py --threads 5 --scenario low-rate --yes

PENTING:
Jalankan dari network namespace ids-attacker.
Jangan jalankan langsung dari host Raspberry Pi.
"""

import argparse
import json
import os
import signal
import statistics
import sys
import threading
import time
import uuid
from datetime import datetime

import requests


# =========================================================
# 1. KONFIGURASI (dibaca dari /etc/garda-iot/garda.env bila ada)
# =========================================================

def _load_env(path):
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    values[k.strip()] = v.split("#", 1)[0].strip().strip('"').strip("'")
    except OSError:
        pass
    return values


_ENV = _load_env(os.environ.get("GARDA_ENV_FILE", "/etc/garda-iot/garda.env"))
_HERE = os.path.dirname(os.path.abspath(__file__))


def env(key, default):
    return os.environ.get(key) or _ENV.get(key) or default


IP_ESP32 = env("GARDA_ESP32_IP", "192.168.1.76")
IDS_SERVER_URL = f"http://{env('GARDA_IDS_HOST_IP', '10.200.0.1')}:{env('GARDA_PORT', '5000')}"
IDS_EXPECTED_ATTACKER_IP = env("GARDA_ATTACKER_IP", "10.200.0.2")
IDS_TOKEN_PATH = env("GARDA_IDS_TOKEN_PATH", os.path.join(_HERE, ".ids_test_token"))
REQUEST_TIMEOUT = (1, 2)
REGISTER_EVERY = 120  # detik; TTL registrasi di server 180 detik


# =========================================================
# 2. STATE DAN STATISTIK
# =========================================================

sukses = 0
gagal = 0
latencies = []
lock = threading.Lock()
stop_event = threading.Event()   # hentikan semua
pause_event = threading.Event()  # set = sedang jeda (mode pulse)
t_mulai = 0.0


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def read_token():
    with open(IDS_TOKEN_PATH, "r", encoding="utf-8") as f:
        token = f.read().strip()
    if not token:
        raise RuntimeError("Token IDS kosong.")
    return token


# =========================================================
# 3. KOMUNIKASI DENGAN IDS
# =========================================================

def register_test_client(token, quiet=False):
    """Daftarkan IP namespace ke IDS (bukti atribusi tambahan)."""
    try:
        response = requests.post(
            f"{IDS_SERVER_URL}/register-test-client",
            headers={"X-IDS-Test-Token": token},
            timeout=5,
        )
        response.raise_for_status()
        data = response.json()
        if data.get("ok") is not True:
            raise RuntimeError("Registrasi ditolak IDS.")
        if data.get("attacker_ip") != IDS_EXPECTED_ATTACKER_IP:
            raise RuntimeError(f"IP tidak sesuai. Diterima: {data.get('attacker_ip')}")
        if not quiet:
            log(f"[REGISTRATION] BERHASIL | Attacker IP: {data['attacker_ip']} | "
                f"TTL: {data.get('expires_in')} detik")
        return True
    except Exception as exc:
        log(f"[REGISTRATION] GAGAL | {type(exc).__name__}: {exc}")
        return False


def warn_if_still_blocked(response):
    """Server v3 mengirim status IPS saat label 'dos'. Blokir bertingkat bisa
    masih aktif dari run sebelumnya (10 menit / 1 jam): trafik run ini akan
    dibuang firewall sejak awal. Hanya peringatan; tidak mengubah apa pun."""
    try:
        ips = (response.json() or {}).get("ips") or {}
    except ValueError:
        return
    strikes = ips.get("offender_strikes") or 0
    if ips.get("attacker_blocked") is True:
        log("[PERINGATAN] IP penguji MASIH DIBLOKIR dari run sebelumnya "
            f"(pelanggaran {strikes} dalam jendela catatan). Trafik run ini akan "
            "dibuang firewall. Untuk run bersih: hentikan (CTRL+C), jalankan "
            "'garda-reset-ips' di Pi, lalu ulangi.")
    elif strikes:
        log(f"[INFO] Riwayat pelanggaran IP penguji: {strikes}. Blokir berikutnya "
            f"{ips.get('next_block_seconds')} detik (tangga {ips.get('block_ladder')}). "
            "Reset dengan 'garda-reset-ips' bila ingin run mulai dari anak tangga pertama.")


def set_label(token, label, run_id, scenario):
    """Beri tahu server label ground truth (dos/normal) untuk dataset."""
    for attempt in range(3):
        try:
            response = requests.post(
                f"{IDS_SERVER_URL}/setlabel",
                headers={"X-IDS-Test-Token": token},
                json={"label": label, "run_id": run_id, "scenario": scenario},
                timeout=5,
            )
            if response.status_code == 200:
                log(f"[LABEL] {label.upper()} (run {run_id})")
                if label == "dos":
                    warn_if_still_blocked(response)
                return True
            log(f"[LABEL] Ditolak ({response.status_code}): {response.text[:120]}")
            return False
        except requests.RequestException as exc:
            log(f"[LABEL] Percobaan {attempt + 1} gagal: {type(exc).__name__}")
            time.sleep(1)
    return False


# =========================================================
# 4. WORKER
# =========================================================

def attack(target_url, delay_ms):
    global sukses, gagal
    session = requests.Session()
    while not stop_event.is_set():
        if pause_event.is_set():
            stop_event.wait(0.1)
            continue
        start_time = time.perf_counter()
        try:
            response = session.get(target_url, timeout=REQUEST_TIMEOUT,
                                   headers={"Connection": "close"})
            latency = (time.perf_counter() - start_time) * 1000
            with lock:
                if response.status_code == 200:
                    sukses += 1
                    latencies.append(latency)
                else:
                    gagal += 1
            response.close()
        except requests.RequestException:
            with lock:
                gagal += 1
        stop_event.wait(delay_ms / 1000.0)
    session.close()


def monitor():
    while not stop_event.wait(5):
        with lock:
            total = sukses + gagal
            avg_latency = statistics.mean(latencies[-2000:]) if latencies else 0
            s, g = sukses, gagal
        elapsed = max(time.monotonic() - t_mulai, 0.001)
        state = "JEDA" if pause_event.is_set() else "SERANG"
        log(f"[MONITOR] {state} | Total: {total} | Sukses: {s} | Gagal: {g} | "
            f"RPS efektif: {s / elapsed:.1f} | Latency avg: {avg_latency:.2f} ms")


# =========================================================
# 5. MAIN
# =========================================================

def parse_args():
    p = argparse.ArgumentParser(description="GARDA-IoT DoS test (lab only)")
    p.add_argument("--duration", type=float, default=80, help="durasi total (detik), default 80")
    p.add_argument("--threads", type=int, default=15, help="jumlah thread, default 15")
    p.add_argument("--delay-ms", type=float, default=10, help="jeda per thread (ms), default 10")
    p.add_argument("--pulse", default="", help="mode putus-sambung ON:OFF detik, mis. 15:10")
    p.add_argument("--scenario", default="", help="nama skenario untuk dataset")
    p.add_argument("--no-label", action="store_true", help="jangan panggil /setlabel")
    p.add_argument("--yes", "-y", action="store_true", help="tanpa menekan ENTER")
    return p.parse_args()


def main():
    global t_mulai
    args = parse_args()

    target_url = f"http://{IP_ESP32}/ping"
    if args.threads < 1 or args.threads > 64:
        sys.exit("[CONFIG ERROR] --threads harus 1..64")
    if args.duration <= 0 or args.duration > 3600:
        sys.exit("[CONFIG ERROR] --duration harus 1..3600 detik")

    pulse_on = pulse_off = 0.0
    if args.pulse:
        try:
            pulse_on, pulse_off = (float(x) for x in args.pulse.split(":"))
            assert pulse_on > 0 and pulse_off > 0
        except Exception:
            sys.exit("[CONFIG ERROR] --pulse harus berbentuk ON:OFF, mis. 15:10")

    scenario = args.scenario or (
        f"pulse-{args.pulse}" if args.pulse else f"flood-{args.threads}t-{int(args.delay_ms)}ms"
    )
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]

    print("=" * 65)
    print(" DoS Attacker v9.0 — Registered HTTP Multi-Thread Test")
    print("=" * 65)
    print(f" Run ID       : {run_id}")
    print(f" Skenario     : {scenario}")
    print(f" Target URL   : {target_url}")
    print(f" IDS Server   : {IDS_SERVER_URL}")
    print(f" Attacker IP  : {IDS_EXPECTED_ATTACKER_IP}")
    print(f" Threads      : {args.threads}")
    print(f" Delay        : {args.delay_ms} ms per thread")
    print(f" Durasi       : {args.duration} detik")
    print(f" Pulse        : {args.pulse or 'tidak'}")
    print(f" Label otomatis: {'tidak' if args.no_label else 'ya (dos -> normal)'}")
    print("=" * 65)

    try:
        token = read_token()
    except Exception as exc:
        sys.exit(f"[CONFIG ERROR] Token tidak terbaca ({IDS_TOKEN_PATH}): {exc}")

    if not args.yes:
        input("\nTekan ENTER untuk registrasi dan memulai pengujian...")

    if not register_test_client(token):
        sys.exit("[STOP] Registrasi gagal. Tidak ada trafik pengujian.")

    labelled = False
    if not args.no_label:
        labelled = set_label(token, "dos", run_id, scenario)
        if not labelled:
            log("[WARN] Label 'dos' gagal; data tetap direkam tetapi labelnya salah.")

    def handle_exit(sig, frame):
        if not stop_event.is_set():
            print()
            log("[STOP] CTRL+C diterima. Menghentikan pengujian...")
            stop_event.set()

    signal.signal(signal.SIGINT, handle_exit)
    signal.signal(signal.SIGTERM, handle_exit)

    log("[START] Memulai pengujian HTTP...")
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    t_mulai = time.monotonic()
    deadline = t_mulai + args.duration
    threading.Thread(target=monitor, daemon=True).start()
    workers = [threading.Thread(target=attack, args=(target_url, args.delay_ms), daemon=True)
               for _ in range(args.threads)]
    for w in workers:
        w.start()

    last_register = time.monotonic()
    phases = []
    phase_start = time.monotonic()
    try:
        while not stop_event.is_set():
            now = time.monotonic()
            if now >= deadline:
                log(f"[STOP] Durasi pengujian {args.duration:g} detik tercapai.")
                break
            if pulse_on:
                limit = pulse_off if pause_event.is_set() else pulse_on
                if now - phase_start >= limit:
                    phases.append({"state": "off" if pause_event.is_set() else "on",
                                   "seconds": round(now - phase_start, 2)})
                    if pause_event.is_set():
                        pause_event.clear()
                        log("[PULSE] Serangan dilanjutkan")
                    else:
                        pause_event.set()
                        log("[PULSE] Serangan dijeda")
                    phase_start = now
            if now - last_register >= REGISTER_EVERY:
                register_test_client(token, quiet=True)
                last_register = now
            stop_event.wait(0.2)
    finally:
        stop_event.set()
        for w in workers:
            w.join(timeout=3)
        if labelled:
            set_label(token, "normal", run_id, scenario)

    duration = time.monotonic() - t_mulai
    with lock:
        total_sukses, total_gagal, final_lat = sukses, gagal, list(latencies)

    summary = {
        "run_id": run_id, "scenario": scenario, "started_at": started_at,
        "ended_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "duration_seconds": round(duration, 2), "threads": args.threads,
        "delay_ms": args.delay_ms, "pulse": args.pulse or None,
        "target": target_url, "attacker_ip": IDS_EXPECTED_ATTACKER_IP,
        "requests_ok": total_sukses, "requests_failed": total_gagal,
        "rps_effective": round(total_sukses / max(duration, 0.001), 2),
        "latency_ms_avg": round(statistics.mean(final_lat), 2) if final_lat else None,
        "latency_ms_max": round(max(final_lat), 2) if final_lat else None,
        "labelled": labelled, "pulse_phases": phases,
    }
    try:
        os.makedirs(os.path.join(_HERE, "runs"), exist_ok=True)
        with open(os.path.join(_HERE, "runs", f"{run_id}.json"), "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
    except OSError as exc:
        log(f"[WARN] Ringkasan tidak tersimpan: {exc}")

    print("\n" + "=" * 65)
    print(" PENGUJIAN SELESAI")
    print("=" * 65)
    print(f" Run ID          : {run_id}")
    print(f" Durasi          : {duration:.2f} detik")
    print(f" Total sukses    : {total_sukses}")
    print(f" Total gagal     : {total_gagal}")
    if final_lat:
        print(f" Latency rata-rata: {statistics.mean(final_lat):.2f} ms")
        print(f" Latency maksimum : {max(final_lat):.2f} ms")
        print(f" Latency minimum  : {min(final_lat):.2f} ms")
    print(f" RPS efektif     : {summary['rps_effective']:.2f} req/s")
    print(f" Ringkasan       : runs/{run_id}.json")
    print("=" * 65)


if __name__ == "__main__":
    main()
