#!/usr/bin/env python3
"""Uji offline garda_observability.py: AUTO_BLOCK sekali per blokir, XAI, MITRE,
tangga blokir, reset operator.
Semua berkas ditulis ke direktori sementara, bukan /var/log/garda-iot.
usage: test_obs.py <direktori berisi garda_observability.py>"""
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

spec = importlib.util.spec_from_file_location("gobs_test", Path(sys.argv[1]) / "garda_observability.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
tmp = Path(tempfile.mkdtemp(prefix="garda_obs_test_"))
m.LOG_DIR = tmp / "log"
m.STATE_DIR = tmp / "state"
m.EVENTS_FILE = m.LOG_DIR / "events.jsonl"
m.TELEMETRY_FILE = m.LOG_DIR / "telemetry.jsonl"
m.CASE_DATA_DIR = m.LOG_DIR / "cases"
m.STATE_FILE = m.STATE_DIR / "state.json"
m.LOCK_FILE = m.STATE_DIR / "state.lock"
m.MANAGER_HEALTH_FILE = m.STATE_DIR / "manager_health.json"

g = m.GardaObservability()


def events():
    if not m.EVENTS_FILE.exists():
        return []
    return [json.loads(l) for l in m.EVENTS_FILE.read_text().splitlines() if l.strip()]


def ips(case, counter, action, block):
    g.observe_ips_action(case_id=case, ips_counter=counter, action=action, block_status=block,
                         cooldown_status=False, block_seconds=60, src_ip="10.200.0.2", target_ip="192.168.1.76")


ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)))
    ok = ok and cond


ips("A", 19, "IDLE", False)
ips("A", 20, "BLOCKED", True)          # blokir baru milik case A
ips("B", 0, "BLOCKED", True)           # case baru saat blokir A masih aktif (kasus 14:25:59)
ips("B", 0, "BLOCK_REFRESHED", True)
auto = [e for e in events() if e["event_name"] == "AUTO_BLOCK"]
check("blokir warisan tidak dicatat ulang", [e["case_id"] for e in auto] == ["A"], auto)
ips(None, 0, "BLOCK_EXPIRED", False)    # timeout nftables
exp = [e for e in events() if e["event_name"] in ("BLOCK_EXPIRED", "BLOCK_NO_LONGER_ACTIVE")]
check("akhir blokir milik case A", len(exp) == 1 and exp[0]["case_id"] == "A", exp)
ips("C", 20, "BLOCKED", True)          # serangan baru setelah blokir habis
auto = [e for e in events() if e["event_name"] == "AUTO_BLOCK"]
check("blokir baru berikutnya tetap tercatat", [e["case_id"] for e in auto] == ["A", "C"], auto)

# ===================== Fitur 1-3 =====================
OFF = {"offender_strike": 2, "next_block_seconds": 3600, "block_ladder": "60,600,3600",
       "offender_window_hours": 24.0}


def ips2(case, action, block, seconds, offender=None):
    g.observe_ips_action(case_id=case, ips_counter=1, action=action, block_status=block,
                         cooldown_status=True, block_seconds=seconds, src_ip="10.200.0.2",
                         target_ip="192.168.1.76", offender=offender)


def state_cycle(case_states, explain=None):
    out = None
    for st in case_states:
        out = g.observe_state(final_status=st, src_ip="10.200.0.2", device_id="esp32", rtt_ms=20,
                              interval_ms=700, jitter_ms=3, packet_rate=70.0, rf_prediction="dos",
                              xgb_prediction="dos", attack_counter=10, recovery_counter=0, explain=explain)
    return out


calls = []
XAI = {"xai_reason": "packet_rate 69.6pps (normal 1.7, x41) 86%", "xai_top_feature": "packet_rate",
       "xai_top_share": 0.86, "xai_status": "ok",
       "xai": {"version": 1, "rank": "packet_rate,rtt_ms,interval_ms,jitter_ms",
               "features": {"packet_rate": {"value": 69.6, "share": 0.86, "direction": "dos"}}}}


def explain_ok():
    calls.append(1)
    return dict(XAI)


# 1. XAI + MITRE pada DOS_CONFIRMED; explain dipanggil sekali saja
state_cycle(["NORMAL", "UNDER MONITORING", "CONFIRMED DOS ATTACK", "DOS ATTACK IN PROGRESS"], explain=explain_ok)
conf = [e for e in events() if e["event_name"] == "DOS_CONFIRMED"]
check("DOS_CONFIRMED memuat alasan XAI", conf and conf[-1].get("xai_top_feature") == "packet_rate"
      and conf[-1]["xai"]["features"]["packet_rate"]["share"] == 0.86, conf)
check("explain dihitung sekali per insiden", len(calls) == 1, calls)
mitre = conf[-1].get("mitre", {})
check("MITRE ICS T0814 / TA0107", mitre.get("ics", {}).get("id") == "T0814"
      and mitre["ics"].get("tactic_id") == "TA0107", mitre)
check("MITRE Enterprise T1499.002 / TA0040", mitre.get("enterprise", {}).get("id") == "T1499.002"
      and mitre["enterprise"].get("tactic_id") == "TA0040", mitre)
case1 = conf[-1]["case_id"]
state_cycle(["RECOVERY MONITORING", "NORMAL"])

# 2. explain gagal -> alert tetap keluar dengan xai_reason=unavailable


def explain_bad():
    raise RuntimeError("uji")


state_cycle(["UNDER MONITORING", "CONFIRMED DOS ATTACK"], explain=explain_bad)
conf = [e for e in events() if e["event_name"] == "DOS_CONFIRMED"]
check("explain gagal -> DOS_CONFIRMED tetap tercatat", len(conf) == 2
      and conf[-1]["xai_reason"] == "unavailable" and conf[-1]["xai_status"].startswith("error:"), conf[-1])
case2 = conf[-1]["case_id"]
# 3. Tanpa explain (pemanggil lama) -> xai_reason tetap ada untuk deskripsi rule Wazuh
state_cycle(["RECOVERY MONITORING", "NORMAL", "UNDER MONITORING", "CONFIRMED DOS ATTACK"])
conf = [e for e in events() if e["event_name"] == "DOS_CONFIRMED"]
check("tanpa explain -> xai_reason=unavailable", conf[-1].get("xai_reason") == "unavailable", conf[-1])
case3 = conf[-1]["case_id"]

# 4. AUTO_BLOCK membawa info tangga + D3FEND, dan BLOCK_EXPIRED memakai durasi insiden
ips2(None, "BLOCK_EXPIRED", False, 60)    # akhiri blokir case C dari uji lama
ips2(case3, "BLOCKED", True, 600, OFF)
ab = [e for e in events() if e["event_name"] == "AUTO_BLOCK"][-1]
check("AUTO_BLOCK: durasi 600 s, pelanggaran ke-2, escalated", ab.get("block_duration_seconds") == 600
      and ab.get("offender_strike") == 2 and ab.get("escalated") is True and ab.get("next_block_seconds") == 3600, ab)
check("AUTO_BLOCK: D3FEND D3-ITF", ab.get("d3fend", {}).get("id") == "D3-ITF", ab)
st = json.loads(m.STATE_FILE.read_text())
st["last_block_seen_unix"] = st["last_block_seen_unix"] - 120   # baru 120 s dari 600 s
m.STATE_FILE.write_text(json.dumps(st))
ips2(None, "BLOCK_EXPIRED", False, 60, OFF)   # nilai default 60 tidak boleh dipakai
end = [e for e in events() if e["event_name"] in ("BLOCK_EXPIRED", "BLOCK_NO_LONGER_ACTIVE")][-1]
check("blokir 600 s hilang setelah 120 s -> BLOCK_NO_LONGER_ACTIVE (bukan EXPIRED)",
      end["event_name"] == "BLOCK_NO_LONGER_ACTIVE" and end.get("configured_block_seconds") == 600, end)

state_cycle(["RECOVERY MONITORING", "NORMAL", "UNDER MONITORING", "CONFIRMED DOS ATTACK"])
case4 = [e for e in events() if e["event_name"] == "DOS_CONFIRMED"][-1]["case_id"]
ips2(case4, "BLOCKED", True, 600, OFF)
st = json.loads(m.STATE_FILE.read_text())
st["last_block_seen_unix"] = st["last_block_seen_unix"] - 601
m.STATE_FILE.write_text(json.dumps(st))
ips2(None, "BLOCK_EXPIRED", False, 60, OFF)
end = [e for e in events() if e["event_name"] in ("BLOCK_EXPIRED", "BLOCK_NO_LONGER_ACTIVE")][-1]
check("blokir 600 s habis normal -> BLOCK_EXPIRED", end["event_name"] == "BLOCK_EXPIRED"
      and end["case_id"] == case4, end)

# 5. Reset operator -> UNBLOCK_APPLIED reason operator_reset
state_cycle(["RECOVERY MONITORING", "NORMAL", "UNDER MONITORING", "CONFIRMED DOS ATTACK"])
case5 = [e for e in events() if e["event_name"] == "DOS_CONFIRMED"][-1]["case_id"]
ips2(case5, "BLOCKED", True, 3600, dict(OFF, offender_strike=3))
state_cycle(["RECOVERY MONITORING", "NORMAL"])
ips2(None, "RESET_UNBLOCKED", False, 60)
unb = [e for e in events() if e["event_name"] == "UNBLOCK_APPLIED"][-1]
check("reset operator -> UNBLOCK_APPLIED operator_reset", unb["reason"] == "operator_reset"
      and unb["case_id"] == case5, unb)

# 6. Kategori event baru & audit
r = m.emit_event("OFFENDER_RESET", None, src_ip="10.200.0.2", reason="operator_reset", removed_strikes=3)
check("OFFENDER_RESET = operator_action", r["event_type"] == "operator_action", r)
audit = m.operator_audit_snapshot(case1)
check("audit memuat xai_reason & MITRE", audit.get("xai_reason", "").startswith("packet_rate")
      and audit.get("mitre", {}).get("ics", {}).get("id") == "T0814", audit.get("xai_reason"))


def no_lists(o):
    if isinstance(o, list):
        return False
    if isinstance(o, dict):
        return all(no_lists(v) for v in o.values())
    return True


check("event tanpa array (decoder Wazuh)", all(no_lists(e) for e in events()))
check("tidak ada nilai null di event baru", all(v is not None for e in events()
      if e["event_name"] in ("DOS_CONFIRMED", "AUTO_BLOCK") for k, v in e.items() if k != "case_id"),
      [e for e in events() if e["event_name"] in ("DOS_CONFIRMED", "AUTO_BLOCK")])
print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
sys.exit(0 if ok else 1)
