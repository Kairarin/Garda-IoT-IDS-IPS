#!/usr/bin/env python3
"""
Uji dataset v2 di SANDBOX (seperti test_server_e2e.py; tidak menyentuh sistem
yang berjalan, tanpa sudo/nft, tanpa port):
  - HMAC telemetri: tanpa tanda tangan / salah -> 401 + event (dibatasi 1/menit)
  - nomor urut: boot baru, seq_gap, duplikat (200, tidak diproses), replay (409),
    boot lama (409)
  - kolom baru di telemetry.jsonl + CSV v2 (fw, boot, seq, probe_ok, gw_*, sesi)
  - /status: telemetry_auth, gateway, session
  - unit: GatewayMeter (laju, counter reset, data basi, sumber teratas) dan
    SeqGuard (simpan/muat ulang, require_seq)
usage: test_telemetry_v2.py <folder sumber edge-server> <folder model>
"""
import contextlib
import csv
import hashlib
import hmac
import io
import json
import os
import shutil
import sys
import tempfile
import time

SRC = os.path.abspath(sys.argv[1])
MODELS = os.path.abspath(sys.argv[2])
SB = tempfile.mkdtemp(prefix="garda_v2_")
LOG = os.path.join(SB, "log")
STATE = os.path.join(SB, "state")
os.makedirs(LOG)
os.makedirs(STATE)

for name in ("garda_xai.py", "garda_offenders.py", "garda_gateway.py", "garda_seqguard.py", "dashboard.html"):
    shutil.copy(os.path.join(SRC, name), SB)
obs = open(os.path.join(SRC, "garda_observability.py"), encoding="utf-8").read()
obs = obs.replace("Path('/var/log/garda-iot')", f"Path({LOG!r})").replace("Path('/var/lib/garda-iot')", f"Path({STATE!r})")
open(os.path.join(SB, "garda_observability.py"), "w", encoding="utf-8").write(obs)
srv = open(os.path.join(SRC, "server.py"), encoding="utf-8").read()
srv = srv.replace('"/var/log/ids_alerts.log"', repr(os.path.join(SB, "ids_alerts.log")))
srv = srv.replace('sys.path.insert(0, "/opt/garda-iot")', "pass  # sandbox")
open(os.path.join(SB, "server.py"), "w", encoding="utf-8").write(srv)

KEY = "ab" * 32
open(os.path.join(SB, "telemetry.key"), "w").write(KEY + "\n")
SESSION = os.path.join(SB, "session.json")
CSV_PATH = os.path.join(SB, "dataset_v2.csv")
with open(os.path.join(SB, "garda.env"), "w") as f:
    f.write("\n".join([
        f"GARDA_MODEL_DIR={MODELS}", f"GARDA_CSV_FILE={CSV_PATH}",
        f"GARDA_OFFENDER_FILE={SB}/offenders.json", f"GARDA_OPERATOR_TOKEN_FILE={SB}/op.token",
        f"GARDA_IDS_TOKEN_PATH={SB}/test.token", f"GARDA_TELEGRAM_HEARTBEAT={SB}/hb.json",
        "GARDA_IPS_ENABLED=0", "GARDA_GATEWAY_METER=0",
        f"GARDA_TELEMETRY_KEY_FILE={SB}/telemetry.key", f"GARDA_SEQ_STATE_FILE={SB}/seq.json",
        f"GARDA_SESSION_FILE={SESSION}",
    ]) + "\n")
os.environ["GARDA_ENV_FILE"] = os.path.join(SB, "garda.env")
os.environ["COLUMNS"] = "130"
sys.path.insert(0, SB)
os.chdir(SB)

with contextlib.redirect_stdout(io.StringIO()):
    import server as S  # noqa: E402
import garda_gateway as GG  # noqa: E402
import garda_seqguard as SQ  # noqa: E402

ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)[:600]))
    ok = ok and bool(cond)


S.ips_get_set_status_cached = lambda name: False
S.ips_get_set_status = lambda name: False
client = S.app.test_client()


def events(name=None):
    path = sys.modules["garda_observability"].EVENTS_FILE
    if not path.exists():
        return []
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    return [r for r in rows if name is None or r["event_name"] == name]


def telemetry():
    path = sys.modules["garda_observability"].TELEMETRY_FILE
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def body(boot="a1b2c3d4", seq=1, pps=0.0, probe_ok=3, **kw):
    d = {"device_id": "ESP32-IDS-01", "fw": "7.0", "boot": boot, "seq": seq, "timestamp": 1000 + seq,
         "interval_ms": 500, "rtt_ms": 12, "jitter_ms": 2, "probe_ok": probe_ok, "packet_rate": pps,
         "heap_usage": 40.0, "cpu_load": 3.0, "http_success_rate": 100.0, "communication_loss": 0.0,
         "timeout_rate": 0.0, "network_health": 100.0}
    d.update(kw)
    return json.dumps(d, separators=(",", ":")).encode()


def post(raw, sig="auto"):
    headers = {"Content-Type": "application/json"}
    if sig == "auto":
        sig = hmac.new(KEY.encode(), raw, hashlib.sha256).hexdigest()
    if sig is not None:
        headers["X-GARDA-Signature"] = sig
    with contextlib.redirect_stdout(io.StringIO()):
        return client.post("/data", data=raw, headers=headers)


check("kunci HMAC dibaca dari file", S.TELEMETRY_HMAC_KEY == KEY)

# ---- gerbang tiruan: dua bacaan counter, 2 detik terpisah
clock = [100.0]


def doc(to_p, to_b, syn, new, frm, rst, srcs, flows):
    rules = [("gw_to_esp", to_p, to_b), ("gw_syn", syn, syn * 60), ("gw_newconn", new, new * 60),
             ("gw_from_esp", frm, frm * 80), ("gw_rst_from_esp", rst, rst * 40)]
    items = [{"rule": {"chain": "acct", "comment": n, "expr": [{"counter": {"packets": p, "bytes": b}}]}}
             for n, p, b in rules]
    items.append({"set": {"name": "srcs", "elem": [{"elem": {"val": ip, "expires": 100, "counter": {"packets": n, "bytes": 0}}}
                                                   for ip, n in srcs.items()]}})
    items.append({"set": {"name": "flows", "elem": [{"elem": {"val": {"concat": ["10.200.1.2", 40000 + i]}}}
                                                    for i in range(flows)]}})
    return {"nftables": items}


docs = [doc(100, 10000, 4, 4, 90, 0, {"10.200.1.2": 50}, 2),
        doc(300, 30000, 10, 10, 270, 2, {"10.200.1.2": 150, "10.200.0.2": 40}, 7)]
S.GATEWAY.reader = lambda: docs.pop(0) if docs else None
S.GATEWAY.clock = lambda: clock[0]
S.GATEWAY.sample()
clock[0] = 102.0
S.GATEWAY.sample()
g = S.GATEWAY.snapshot()
check("gerbang: laju paket & byte", g["gw_ok"] and g["gw_pps"] == 100.0 and g["gw_kbps"] == 10.0, g)
check("gerbang: SYN, koneksi baru, balasan, RST", (g["gw_syn_ps"], g["gw_newconn_ps"], g["gw_resp_pps"], g["gw_rst_ps"])
      == (3.0, 3.0, 90.0, 1.0), g)
check("gerbang: flow aktif + sumber teratas", g["gw_flows"] == 7 and g["gw_srcs"] == 2 and g["gw_top_src"] == "10.200.1.2"
      and g["gw_top_src_pps"] == 50.0, g)

# ---- sesi rekaman
json.dump({"tag": "normal-tenang", "since": time.time()}, open(SESSION, "w"))

# ---- HMAC
r = post(body(seq=1), sig=None)
check("tanpa tanda tangan -> 401", r.status_code == 401, r.status_code)
r = post(body(seq=1), sig="0" * 64)
check("tanda tangan salah -> 401", r.status_code == 401, r.status_code)
af = events("TELEMETRY_AUTH_FAILED")
check("TELEMETRY_AUTH_FAILED dicatat sekali (batas 1/menit)", len(af) == 1 and af[0]["event_type"] == "security_event"
      and af[0]["reason"] == "missing_signature", af)
check("telemetri tidak tercatat untuk request ditolak", telemetry() == [], len(telemetry()))

# ---- nomor urut
r = post(body(seq=1))
check("boot baru seq 1 -> 200", r.status_code == 200 and r.get_json().get("status") == "ok", r.data)
check("DEVICE_BOOT_SEEN tercatat", len(events("DEVICE_BOOT_SEEN")) == 1 and events("DEVICE_BOOT_SEEN")[0]["boot_id"] == "a1b2c3d4")
r = post(body(seq=2, pps=1.5))
r2 = post(body(seq=5, pps=2.0, probe_ok=1))
check("seq 2 dan 5 diterima", r.status_code == 200 and r2.status_code == 200)
t = telemetry()
check("seq_gap: 0 lalu 2", [x.get("seq_gap") for x in t] == [None, 0, 2], [x.get("seq_gap") for x in t])
n_before = len(t)
r = post(body(seq=5, pps=2.0, probe_ok=1))
check("seq sama (percobaan ulang) -> 200 duplicate, tidak diproses", r.status_code == 200
      and r.get_json().get("status") == "duplicate" and len(telemetry()) == n_before, r.data)
r = post(body(seq=3))
check("seq lebih kecil (replay) -> 409", r.status_code == 409 and r.get_json().get("error") == "replay", r.data)
rp = events("TELEMETRY_REPLAY_REJECTED")
check("TELEMETRY_REPLAY_REJECTED dicatat", len(rp) == 1 and rp[0]["reason"] == "replay" and rp[0]["event_type"] == "security_event", rp)
r = post(body(boot="0badf00d", seq=1))
check("ESP32 reboot (boot baru) -> 200", r.status_code == 200, r.data)
r = post(body(boot="a1b2c3d4", seq=6))
check("boot lama diputar ulang -> 409 stale_boot", r.status_code == 409 and r.get_json().get("error") == "stale_boot", r.data)

# ---- kolom baru
last = [x for x in telemetry() if x.get("boot_id") == "a1b2c3d4"][-1]
check("telemetry.jsonl: fw, boot, seq, probe_ok, sig_ok", (last.get("fw_version"), last.get("seq"), last.get("probe_ok"),
      last.get("sig_ok")) == ("7.0", 5, 1, True), last)
check("telemetry.jsonl: kolom gerbang", last.get("gw_ok") is True and last.get("gw_pps") == 100.0 and last.get("gw_flows") == 7, last)
check("telemetry.jsonl: sesi + ips_enabled", last.get("session") == "normal-tenang" and last.get("ips_enabled") is False, last)
check("packet_rate apa adanya (tanpa noise)", last.get("packet_rate_pps") == 2.0, last.get("packet_rate_pps"))

deadline = time.time() + 6
rows = []
while time.time() < deadline:
    if os.path.exists(CSV_PATH):
        with open(CSV_PATH, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        if len(rows) >= 4:
            break
    time.sleep(0.2)
check("CSV v2: header = CSV_COLUMNS", rows and list(rows[0].keys()) == S.CSV_COLUMNS, rows[:1])
check("CSV v2: 4 baris (duplikat & ditolak tidak ikut)", len(rows) == 4, len(rows))
if rows:
    rr = rows[2]
    check("CSV v2: nilai baris seq 5", (rr["seq"], rr["seq_gap"], rr["probe_ok"], rr["gw_pps"], rr["session"]) ==
          ("5", "2", "1", "100.0", "normal-tenang"), rr)

st = client.get("/status").get_json()
ta = st.get("telemetry_auth", {})
check("/status: telemetry_auth", ta.get("hmac_enabled") is True and ta.get("bad_signature") == 2
      and ta["sequence"]["counts"]["duplicate"] == 1 and ta["sequence"]["counts"]["replay"] == 1
      and ta["sequence"]["counts"]["stale_boot"] == 1, ta)
check("/status: gateway + session", st.get("gateway", {}).get("gw_ok") is True and st.get("session") == "normal-tenang", st.get("gateway"))

# ---- unit: GatewayMeter
c = [0.0]
seq_docs = [doc(1000, 0, 0, 0, 0, 0, {"1.1.1.1": 10}, 0), doc(50, 0, 0, 0, 0, 0, {"1.1.1.1": 5}, 0)]
m = GG.GatewayMeter(enabled=False, reader=lambda: seq_docs.pop(0), clock=lambda: c[0])
m.sample(); c[0] = 1.0; m.sample()
check("GatewayMeter: counter reset (table dimuat ulang) tidak negatif", m.snapshot()["gw_pps"] == 50.0, m.snapshot())
c[0] = 20.0
check("GatewayMeter: data basi -> None", m.snapshot()["gw_ok"] is False and m.snapshot()["gw_pps"] is None, m.snapshot())
m2 = GG.GatewayMeter(enabled=False, reader=lambda: None, clock=lambda: 0.0)
m2.sample()
check("GatewayMeter: nft gagal -> None + error tercatat", m2.status()["gw_ok"] is False and m2.status()["gw_read_errors"] == 1)

# ---- unit: SeqGuard
p = os.path.join(SB, "sg.json")
g1 = SQ.SeqGuard(p, save_every=1)
g1.check("d", "b1", 1); g1.check("d", "b1", 2); g1.check("d", "b2", 1)
g2 = SQ.SeqGuard(p)
check("SeqGuard: status dimuat ulang (boot lama tetap ditolak)", g2.check("d", "b1", 9)[0] == "stale_boot")
check("SeqGuard: seq lanjut setelah muat ulang", g2.check("d", "b2", 2) == ("ok", 0))
g3 = SQ.SeqGuard(None, require_seq=True)
check("SeqGuard: require_seq menolak sampel tanpa seq", g3.check("d", None, None)[0] == "missing_seq")
check("SeqGuard: tanpa require_seq menerima firmware lama", SQ.SeqGuard(None).check("d", None, None)[0] == "no_seq")

print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
shutil.rmtree(SB, ignore_errors=True)
sys.exit(0 if ok else 1)
