#!/usr/bin/env python3
"""
Uji end-to-end server.py di SANDBOX (dijalankan di Raspberry Pi dengan venv
server, model asli). Tidak menyentuh sistem yang berjalan:
  - salinan server.py & modul ditulis ke folder sementara;
  - semua jalur tulis (events/telemetry/state, ids_alerts.log, CSV, catatan
    pelaku, token) diarahkan ke folder sementara;
  - nftables DIGANTI tiruan (tidak ada perintah sudo/nft yang dijalankan);
  - request dikirim lewat Flask test client (tidak membuka port).
usage: test_server_e2e.py <folder sumber (server.py, garda_*.py, dashboard.html)> <folder model>
"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import types

SRC = os.path.abspath(sys.argv[1])
MODELS = os.path.abspath(sys.argv[2])
SB = tempfile.mkdtemp(prefix="garda_e2e_")
LOG = os.path.join(SB, "log")
STATE = os.path.join(SB, "state")
os.makedirs(LOG)
os.makedirs(STATE)

# ---- salinan sandbox dengan jalur tulis dialihkan
for name in ("garda_xai.py", "garda_offenders.py", "garda_gateway.py", "garda_seqguard.py", "dashboard.html"):
    shutil.copy(os.path.join(SRC, name), SB)
obs = open(os.path.join(SRC, "garda_observability.py"), encoding="utf-8").read()
assert obs.count("Path('/var/log/garda-iot')") == 1 and obs.count("Path('/var/lib/garda-iot')") == 1
obs = obs.replace("Path('/var/log/garda-iot')", f"Path({LOG!r})").replace("Path('/var/lib/garda-iot')", f"Path({STATE!r})")
open(os.path.join(SB, "garda_observability.py"), "w", encoding="utf-8").write(obs)
srv = open(os.path.join(SRC, "server.py"), encoding="utf-8").read()
ALERT_LOG = os.path.join(SB, "ids_alerts.log")
assert srv.count('"/var/log/ids_alerts.log"') == 1
srv = srv.replace('"/var/log/ids_alerts.log"', repr(ALERT_LOG))
srv = srv.replace('sys.path.insert(0, "/opt/garda-iot")', "pass  # sandbox")
open(os.path.join(SB, "server.py"), "w", encoding="utf-8").write(srv)

OP_TOKEN, TEST_TOKEN = "op-token-uji", "test-token-uji"
open(os.path.join(SB, "op.token"), "w").write(OP_TOKEN)
open(os.path.join(SB, "test.token"), "w").write(TEST_TOKEN)
with open(os.path.join(SB, "garda.env"), "w") as f:
    f.write("\n".join([
        f"GARDA_MODEL_DIR={MODELS}", f"GARDA_CSV_FILE={SB}/dataset.csv",
        f"GARDA_OFFENDER_FILE={SB}/offenders.json", f"GARDA_OPERATOR_TOKEN_FILE={SB}/op.token",
        f"GARDA_IDS_TOKEN_PATH={SB}/test.token", f"GARDA_TELEGRAM_HEARTBEAT={SB}/hb.json",
        "GARDA_IPS_ENABLED=0",            # watchdog tidak dijalankan; IPS diaktifkan manual + nft tiruan
        "GARDA_ATTACKER_IP=10.200.0.2", "GARDA_CONFIRM_K=10", "GARDA_RECOVERY_R=5",
        "GARDA_BLOCK_LADDER=60,600,3600", "GARDA_OFFENDER_WINDOW_SECONDS=86400",
        # dataset v2: tanpa kunci HMAC (file tidak ada), tanpa pembaca nft, status di sandbox
        f"GARDA_TELEMETRY_KEY_FILE={SB}/tidak-ada.key", "GARDA_GATEWAY_METER=0",
        f"GARDA_SEQ_STATE_FILE={SB}/seq.json", f"GARDA_SESSION_FILE={SB}/session.json",
    ]) + "\n")
os.environ["GARDA_ENV_FILE"] = os.path.join(SB, "garda.env")
os.environ["COLUMNS"] = "130"
sys.path.insert(0, SB)
os.chdir(SB)

with contextlib.redirect_stdout(io.StringIO()):
    import server as S  # noqa: E402

ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)[:600]))
    ok = ok and bool(cond)


check("sandbox: event ditulis ke folder sementara", str(S.GARDA.__class__.__module__) == "garda_observability"
      and sys.modules["garda_observability"].EVENTS_FILE.as_posix().startswith(LOG.replace(os.sep, "/")))
check("model & XAI siap", S.ML_READY and S.XAI_EXPLAINER is not None)


# ---- nftables tiruan (tidak ada sudo/nft)
class FakeNft:
    def __init__(self):
        self.blocked = False
        self.cooldown = False
        self.batches = []

    def batch(self, commands):
        self.batches.append(list(commands))
        for c in commands:
            if c.startswith("add element") and "blocked_attackers" in c:
                self.blocked = True
            if c.startswith("add element") and "cooldown_guard" in c:
                self.cooldown = True
        if commands and all(c.startswith("delete") for c in commands):
            for c in commands:
                if "blocked_attackers" in c:
                    self.blocked = False
                if "cooldown_guard" in c:
                    self.cooldown = False
        return types.SimpleNamespace(returncode=0, stderr="")

    def status(self, name):
        return self.blocked if name == "blocked_attackers" else self.cooldown


NFT = FakeNft()
S._nft_batch = NFT.batch
S.ips_get_set_status = NFT.status
S.ips_get_set_status_cached = NFT.status
S.ips_get_block_status = lambda: NFT.blocked
S.IPS_ENABLED = True
client = S.app.test_client()


def events(name=None):
    path = sys.modules["garda_observability"].EVENTS_FILE
    if not path.exists():
        return []
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    return [r for r in rows if name is None or r["event_name"] == name]


def send(n, interval, rtt, jitter, pps, flow=None):
    out = []
    for _ in range(n):
        if flow is not None:
            with S._flow_lock:
                S._flow["available"] = True
                S._flow["observe_pps"] = 80.0 if flow else 0.0
                S._flow["last_active_at"] = time.monotonic() if flow else 0.0
        with contextlib.redirect_stdout(io.StringIO()):
            r = client.post("/data", json={"device_id": "esp32-uji", "timestamp": 1, "interval_ms": interval,
                                           "rtt_ms": rtt, "jitter_ms": jitter, "packet_rate": pps,
                                           "heap_usage": 40.0, "cpu_load": 20.0})
        assert r.status_code == 200, r.data
        out.append(r.get_json()["final_status"])
    return out


NORMAL = (659, 20, 2, 1.7)
FLOOD = (700, 19, 3, 69.6)
WIFI_SLOW = (650, 450, 600, 1.5)

# 1. Baseline normal
out = send(40, *NORMAL, flow=False)
check("40 sampel normal -> NORMAL", set(out) == {"NORMAL"}, set(out))
check("baseline bergulir terisi (40 sampel)", S.XAI_BASELINE.get()[1] == "rolling_normal_n40", S.XAI_BASELINE.get()[1])

# 2. WiFi lambat tanpa trafik masuk -> ditahan gerbang, dengan alasan XAI
out = send(15, *WIFI_SLOW, flow=False)
held = events("DOS_CONFIRM_HELD")
check("WiFi lambat: tidak dikonfirmasi (gerbang)", "CONFIRMED DOS ATTACK" not in out, out)
check("DOS_CONFIRM_HELD tercatat sekali", len(held) == 1, held)
if held:
    h = held[0]
    print("  ditahan, alasan XAI:", h.get("xai_reason"), "|", h.get("xai", {}).get("compute_ms"), "ms")
    check("alasan ditahan = RTT/jitter, bukan packet rate", h.get("xai_top_feature") in ("rtt_ms", "jitter_ms"), h)
    check("baseline yang dipakai = rolling", h["xai"]["baseline_source"] == "rolling_normal_n40", h["xai"])
send(10, *NORMAL, flow=False)

# 3. Flood dengan trafik masuk -> DOS_CONFIRMED + XAI + MITRE, Auto Block ke-1 (60 s)
out = send(35, *FLOOD, flow=True)
conf = events("DOS_CONFIRMED")
check("flood: dikonfirmasi", "CONFIRMED DOS ATTACK" in out, out)
check("DOS_CONFIRMED tepat satu", len(conf) == 1, conf)
c = conf[0] if conf else {}
print("  konfirmasi, alasan XAI:", c.get("xai_reason"), "| P(DoS)", c.get("xai", {}).get("p_dos_rf"),
      c.get("xai", {}).get("p_dos_xgb"), "|", c.get("xai", {}).get("compute_ms"), "ms")
check("XAI: fitur utama packet_rate", c.get("xai_top_feature") == "packet_rate", c.get("xai_reason"))
check("XAI: 10 sampel DoS dijelaskan", c.get("xai", {}).get("window_samples") in (10, 12), c.get("xai"))
check("XAI: waktu hitung < 1 detik", float(c.get("xai", {}).get("compute_ms", 1e9)) < 1000, c.get("xai"))
check("MITRE T0814 + T1499.002", c.get("mitre", {}).get("ics", {}).get("id") == "T0814"
      and c["mitre"]["enterprise"]["id"] == "T1499.002", c.get("mitre"))
check("atribusi IP penyerang (flow)", c.get("src_ip") == "10.200.0.2", c.get("src_ip"))
lines = open(ALERT_LOG, encoding="utf-8").read().splitlines()
conf_lines = [x for x in lines if " CONFIRMED_DOS_ATTACK " in x]
check("log teks Wazuh: 1 baris CONFIRMED dengan xai_top", len(conf_lines) == 1 and " xai_top=packet_rate:" in conf_lines[0],
      conf_lines)
check("log teks: baris lain tanpa xai_top (format lama)", all("xai_top" not in x for x in lines if x not in conf_lines))
ab = events("AUTO_BLOCK")
check("AUTO_BLOCK ke-1: 60 s, pelanggaran 1", len(ab) == 1 and ab[0]["block_duration_seconds"] == 60
      and ab[0]["offender_strike"] == 1 and ab[0]["escalated"] is False and ab[0]["next_block_seconds"] == 600, ab)
check("AUTO_BLOCK: D3FEND", ab and ab[0].get("d3fend", {}).get("id") == "D3-ITF")
check("nft: perintah blokir 60 s", any("timeout 60s" in b[0] for b in NFT.batches), NFT.batches[:1])

# 4. Pulih
out = send(8, *NORMAL, flow=False)
check("pulih -> NORMAL", out[-1] == "NORMAL", out)
check("RECOVERY_COMPLETE tercatat", len(events("RECOVERY_COMPLETE")) == 1)

# 5. Blokir habis (memori pelaku masih ada) -> pulsa ke-2 diblokir 10 menit
NFT.blocked = False
send(3, *NORMAL, flow=False)
out = send(12, *FLOOD, flow=True)
ab = events("AUTO_BLOCK")
check("pulsa ke-2: AUTO_BLOCK 600 s, pelanggaran 2, escalated", len(ab) == 2 and ab[1]["block_duration_seconds"] == 600
      and ab[1]["offender_strike"] == 2 and ab[1]["escalated"] is True, ab[-1:])
check("nft: perintah blokir 600 s + memori 900 s", any("timeout 600s" in b[0] and "timeout 900s" in b[3]
                                                       for b in NFT.batches), NFT.batches[-1:])
send(8, *NORMAL, flow=False)

# 6. /setlabel memberi info blokir ke skrip uji
r = client.post("/setlabel", json={"label": "dos", "run_id": "uji", "scenario": "uji"},
                headers={"X-IDS-Test-Token": TEST_TOKEN})
j = r.get_json()
check("/setlabel dos -> info IPS", r.status_code == 200 and j.get("ips", {}).get("attacker_blocked") is True
      and j["ips"]["offender_strikes"] == 2 and j["ips"]["next_block_seconds"] == 3600, j)
client.post("/setlabel", json={"label": "normal"}, headers={"X-IDS-Test-Token": TEST_TOKEN})

# 7. /status
st = client.get("/status").get_json()
check("/status: info tangga & XAI", st.get("xai_ready") is True and st.get("ips_block", {}).get("offender_strike") == 2
      and st["ips_block"]["block_seconds"] == 600, st.get("ips_block"))

# 8. /ips/reset: keamanan lalu reset
r = client.post("/ips/reset", json={}, headers={"X-GARDA-Operator-Token": "salah"})
check("/ips/reset token salah -> 401", r.status_code == 401, r.status_code)
r = client.post("/ips/reset", json={}, headers={"X-GARDA-Operator-Token": TEST_TOKEN})
check("/ips/reset dengan token skrip serangan -> 401", r.status_code == 401, r.status_code)
r = client.post("/ips/reset", json={}, headers={"X-GARDA-Operator-Token": OP_TOKEN},
                environ_base={"REMOTE_ADDR": "192.168.1.50"})
check("/ips/reset dari LAN -> 403", r.status_code == 403, r.status_code)
r = client.post("/ips/reset", json={}, headers={"X-GARDA-Operator-Token": OP_TOKEN, "X-Forwarded-For": "1.2.3.4"})
check("/ips/reset lewat proxy -> 403", r.status_code == 403, r.status_code)
with S._flow_lock:
    S._flow["drop_pps"] = 50.0
r = client.post("/ips/reset", json={}, headers={"X-GARDA-Operator-Token": OP_TOKEN})
check("/ips/reset saat penyerang masih mengirim -> 409", r.status_code == 409, r.get_json())
with S._flow_lock:
    S._flow["drop_pps"] = 0.0
r = client.post("/ips/reset", json={}, headers={"X-GARDA-Operator-Token": OP_TOKEN})
j = r.get_json()
check("/ips/reset berhasil", r.status_code == 200 and j.get("block_removed") and j.get("removed_strikes") == 2, j)
check("nft tiruan: blokir & memori dilepas", not NFT.blocked and not NFT.cooldown)
rs = events("OFFENDER_RESET")
check("OFFENDER_RESET tercatat", len(rs) == 1 and rs[0]["reason"] == "operator_reset" and rs[0]["removed_strikes"] == 2, rs)
send(2, *NORMAL, flow=False)
unb = events("UNBLOCK_APPLIED")
check("UNBLOCK_APPLIED reason operator_reset", unb and unb[-1]["reason"] == "operator_reset", unb)
check("setelah reset: blokir berikutnya 60 s", S.ips_block_info()["next_block_seconds"] == 60)

# 9. Reset ditolak saat siklus serangan aktif
send(3, *FLOOD, flow=True)
r = client.post("/ips/reset", json={}, headers={"X-GARDA-Operator-Token": OP_TOKEN})
check("/ips/reset saat serangan -> 409", r.status_code == 409, r.get_json())
send(10, *NORMAL, flow=False)

# 10. CSV dataset: kolom tidak berubah
time.sleep(1.5)
with open(os.path.join(SB, "dataset.csv"), encoding="utf-8") as f:
    header = f.readline().strip().split(",")
check("CSV dataset: kolom sama persis", header == S.CSV_COLUMNS, header)

# 11. Event: tanpa array, tanpa null pada event baru
rows = events()


def no_lists(o):
    if isinstance(o, list):
        return False
    if isinstance(o, dict):
        return all(no_lists(v) for v in o.values())
    return True


check("semua event tanpa array (decoder Wazuh)", all(no_lists(e) for e in rows))
bad = [e["event_name"] for e in rows if e["event_name"] in ("DOS_CONFIRMED", "DOS_CONFIRM_HELD", "AUTO_BLOCK")
       and any(v is None for k, v in e.items() if k != "case_id")]
check("event baru tanpa nilai null", not bad, bad)
print(f"sandbox: {SB}")
print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
sys.stdout.flush()
sys.stderr.flush()
os._exit(0 if ok else 1)
