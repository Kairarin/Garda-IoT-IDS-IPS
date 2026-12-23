#!/usr/bin/env python3
"""
Uji server.py sebagai PROSES SUNGGUHAN (waitress + HTTP) di sandbox: port lain,
log/state/CSV di folder sementara, IPS mati. Layanan garda-ids dan dataset asli
tidak tersentuh. Meniru ESP32 firmware v7 (seq + HMAC), dengan kunci dari file.
  - aliran sampel bertanda tangan sambil /status dibaca paralel; latensi; CSV lengkap
  - tanpa tanda tangan, kunci salah, replay, duplikat, tanpa seq, JSON rusak, tipe salah
  - server dimatikan paksa (kill -9) lalu menyala lagi: seq berlanjut, CSV utuh
usage: test_server_http.py <folder edge-server> <folder model> [file kunci HMAC]
"""
import csv
import hashlib
import hmac
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

SRC, MODELS = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
SB = tempfile.mkdtemp(prefix="garda_http_")
LOG, STATE = os.path.join(SB, "log"), os.path.join(SB, "state")
os.makedirs(LOG); os.makedirs(STATE)
PORT = 5055
URL = f"http://127.0.0.1:{PORT}"
if len(sys.argv) > 3:
    KEYFILE = sys.argv[3]
else:
    KEYFILE = os.path.join(SB, "telemetry.key")
    open(KEYFILE, "w").write("cd" * 32 + "\n")
KEY = open(KEYFILE, encoding="utf-8").read().strip().encode()

for n in ("garda_xai.py", "garda_offenders.py", "garda_gateway.py", "garda_seqguard.py", "dashboard.html"):
    shutil.copy(os.path.join(SRC, n), SB)
s = open(os.path.join(SRC, "garda_observability.py"), encoding="utf-8").read()
assert s.count("Path('/var/log/garda-iot')") == 1 and s.count("Path('/var/lib/garda-iot')") == 1
open(os.path.join(SB, "garda_observability.py"), "w", encoding="utf-8").write(
    s.replace("Path('/var/log/garda-iot')", f"Path({LOG!r})").replace("Path('/var/lib/garda-iot')", f"Path({STATE!r})"))
s = open(os.path.join(SRC, "server.py"), encoding="utf-8").read()
assert s.count('"/var/log/ids_alerts.log"') == 1 and s.count('sys.path.insert(0, "/opt/garda-iot")') == 1
open(os.path.join(SB, "server.py"), "w", encoding="utf-8").write(
    s.replace('"/var/log/ids_alerts.log"', repr(os.path.join(SB, "ids_alerts.log")))
     .replace('sys.path.insert(0, "/opt/garda-iot")', "pass  # sandbox"))
CSV = os.path.join(SB, "v2.csv")
open(os.path.join(SB, "garda.env"), "w").write("\n".join([
    f"GARDA_PORT={PORT}", f"GARDA_MODEL_DIR={MODELS}", f"GARDA_CSV_FILE={CSV}", "GARDA_IPS_ENABLED=0",
    f"GARDA_OFFENDER_FILE={SB}/offenders.json", f"GARDA_OPERATOR_TOKEN_FILE={SB}/op.token",
    f"GARDA_IDS_TOKEN_PATH={SB}/test.token", f"GARDA_TELEGRAM_HEARTBEAT={SB}/hb.json",
    f"GARDA_TELEMETRY_KEY_FILE={KEYFILE}", "GARDA_TELEMETRY_REQUIRE_SEQ=1", "GARDA_DATA_ALLOWED_IPS=127.0.0.1",
    f"GARDA_SEQ_STATE_FILE={SB}/seq.json", f"GARDA_SESSION_FILE={SB}/session.json"]) + "\n")
ENV = dict(os.environ, GARDA_ENV_FILE=os.path.join(SB, "garda.env"), COLUMNS="130", PYTHONUNBUFFERED="1")
fails = []


def cek(ok, text):
    print(("LULUS " if ok else "GAGAL ") + text)
    if not ok:
        fails.append(text)


def start():
    out = open(os.path.join(SB, "server.out"), "a")
    p = subprocess.Popen([sys.executable, "-u", "server.py"], cwd=SB, env=ENV, stdout=out, stderr=out)
    for _ in range(80):
        try:
            urllib.request.urlopen(URL + "/status", timeout=2).read()
            return p
        except Exception:
            if p.poll() is not None:
                break
            time.sleep(0.25)
    print(open(os.path.join(SB, "server.out")).read()[-3000:])
    sys.exit("GAGAL server sandbox tidak menyala")


def post(body, sig="ok"):
    if not isinstance(body, bytes):
        body = json.dumps(body).encode()
    h = {"Content-Type": "application/json"}
    if sig == "ok":
        h["X-GARDA-Signature"] = hmac.new(KEY, body, hashlib.sha256).hexdigest()
    elif sig:
        h["X-GARDA-Signature"] = sig
    t = time.perf_counter()
    try:
        with urllib.request.urlopen(urllib.request.Request(URL + "/data", body, h), timeout=10) as r:
            r.read()
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    return code, (time.perf_counter() - t) * 1000


def sample(seq, **kw):
    d = {"device_id": "ESP32-UJI", "fw": "7.0", "boot": "a1b2c3d4", "seq": seq, "timestamp": seq * 500,
         "interval_ms": 500, "rtt_ms": 8, "jitter_ms": 2, "probe_ok": 3, "packet_rate": 0.12, "suhu": 28.0,
         "kelembaban": 60.0, "free_heap": 200000, "heap_usage": 32.0, "cpu_load": 5.0, "http_success_rate": 100.0,
         "communication_loss": 0.0, "timeout_rate": 0.0, "network_health": 100.0}
    d.update(kw)
    return d


def rows():
    with open(CSV, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


p = start()
try:
    stop, status_err = threading.Event(), []

    def reader():
        while not stop.is_set():
            try:
                urllib.request.urlopen(URL + "/status", timeout=5).read()
            except Exception as e:
                status_err.append(repr(e))
            time.sleep(0.05)
    ths = [threading.Thread(target=reader, daemon=True) for _ in range(3)]
    [t.start() for t in ths]
    N, lat, codes = 300, [], []
    for i in range(1, N + 1):
        c, ms = post(sample(i))
        codes.append(c); lat.append(ms)
        time.sleep(0.03)
    stop.set(); [t.join() for t in ths]
    lat.sort()
    cek(codes == [200] * N, f"{N} sampel bertanda tangan diterima")
    cek(not status_err, f"/status tetap menjawab saat aliran data ({len(status_err)} gagal)")
    cek(lat[int(.95 * N)] < 250, f"latensi /data: median {lat[N // 2]:.0f} ms, p95 {lat[int(.95 * N)]:.0f} ms, maks {lat[-1]:.0f} ms (periode ESP32 500 ms)")
    time.sleep(1.5)
    r = rows()
    cek(len(r) == N and [int(x["seq"]) for x in r] == list(range(1, N + 1)), f"CSV berisi {len(r)} baris, urut dan tanpa lubang")
    cek(all(x["sig_ok"] == "True" and x["fw_version"] == "7.0" for x in r), "kolom sig_ok dan fw_version terisi")

    cek(post(sample(N))[0] == 200, "duplikat dijawab 200")
    cek(post(sample(5))[0] == 409, "replay ditolak 409")
    cek(post(sample(N + 1), sig=None)[0] == 401, "tanpa tanda tangan ditolak 401")
    cek(post(sample(N + 1), sig="0" * 64)[0] == 401, "tanda tangan salah ditolak 401")
    d = sample(0); d.pop("seq"); d.pop("boot")
    cek(post(d)[0] == 400, "tanpa seq ditolak 400")
    cek(400 <= post(b"{rusak")[0] < 500, "JSON rusak ditolak tanpa 500")
    cek(all(post(sample(N + 1, **bad))[0] == 400 for bad in ({"interval_ms": "abc"}, {"rtt_ms": None}, {"packet_rate": float("nan")}, {"cpu_load": True})),
        "teks/null/NaN di kolom angka ditolak 400")
    cek(post([1, 2])[0] == 400, "JSON bukan objek ditolak 400")
    cek(post(sample(N + 1))[0] == 200, "sampel rusak tidak memakan nomor urut")
    cek(post(sample(N + 2))[0] == 200, "server tetap menerima data setelah masukan rusak")
    time.sleep(1.5)
    cek(len(rows()) == N + 2, "sampel yang ditolak/duplikat tidak masuk CSV")

    p.send_signal(signal.SIGKILL); p.wait()
    p = start()
    cek(post(sample(N + 5))[0] == 200, "setelah kill -9 dan menyala lagi, data berlanjut")
    cek(post(sample(3))[0] == 409, "setelah menyala lagi, replay lama tetap ditolak")
    time.sleep(1.5)
    r = rows()
    cek(len(r) == N + 3 and all(None not in x and None not in x.values() for x in r), "CSV utuh setelah mati mendadak")
    log = open(os.path.join(SB, "server.out"), encoding="utf-8", errors="replace").read()
    tb = log.count("Traceback")
    cek(tb == 0, f"tidak ada traceback di log server ({tb})")
    if tb:
        print(log[log.index("Traceback"):][:900])
finally:
    p.kill(); p.wait()
print("SEMUA LULUS" if not fails else f"{len(fails)} GAGAL")
if not fails:
    shutil.rmtree(SB, ignore_errors=True)
sys.exit(bool(fails))
