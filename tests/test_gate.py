#!/usr/bin/env python3
"""Uji offline gerbang konfirmasi di server.py (tanpa memuat model/Flask).
Fungsi state machine diambil apa adanya dari server.py via ast, lalu dijalankan
dengan variabel global tiruan. usage: test_gate.py <server.py>
Fase 3: event DOS_CONFIRM_HELD juga membawa field XAI (stub)."""
import ast
import logging
import sys
import threading
import time
from collections import deque

src = open(sys.argv[1], encoding="utf-8").read()
tree = ast.parse(src)
WANT = {"_kofn_step", "_confirm_gate_open", "_gate_note_hold", "update_ids_state", "_update_ids_state_consecutive"}
code = "\n\n".join(ast.get_source_segment(src, n) for n in tree.body
                   if isinstance(n, ast.FunctionDef) and n.name in WANT)
assert code.count("def ") >= 5, "fungsi tidak lengkap"

EVENTS = []


class FakeGarda:
    def status(self):
        return {"active_case_id": "CASE-TEST"}


def make_ns(mode="consecutive", require=True, available=True, last_active=0.0):
    ns = {
        "logging": logging, "time": time, "threading": threading,
        "IDS_CONFIRM_MODE": mode, "CONFIRM_REQUIRE_FLOW": require,
        "ATTACK_CONFIRM_THRESHOLD": 10, "RECOVERY_NORMAL_THRESHOLD": 5,
        "IDS_STATE": "NORMAL", "IDS_ATTACK_COUNTER": 0, "IDS_RECOVERY_COUNTER": 0, "IDS_CONFIRM_SHOWN": False,
        "ids_lock": threading.Lock(), "_flow_lock": threading.Lock(),
        "_flow": {"observe_pps": 0.0, "drop_pps": 0.0, "last_active_at": last_active, "available": available},
        "FLOW_MIN_PPS": 5.0, "FLOW_FRESH_SECONDS": 10.0,
        "_gate_hold_pending": False, "_gate_hold_reported": False,
        "_kofn_prev_state": "NORMAL", "_ids_window": deque(maxlen=12),
        "emit_event": lambda name, case, **f: EVENTS.append((name, case, f)),
        "GARDA": FakeGarda(), "IPS_PROTECTED_IP": "192.168.1.76",
        "xai_explain_window": lambda: {"xai_reason": "rtt_ms 450ms (normal 20, x22) 75%",
                                       "xai_top_feature": "rtt_ms", "xai_status": "ok"},
    }
    exec(code, ns)
    return ns


def run(ns, seq):
    return [ns["update_ids_state"](x) for x in seq]


ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)))
    ok = ok and cond


D, N, S = "DOS INDICATED", "NORMAL", "SUSPICIOUS"
for mode in ("consecutive", "kofn"):
    # 1. Tanpa trafik masuk: 15 sampel DoS tidak pernah jadi CONFIRMED, 1 event ditahan.
    EVENTS.clear()
    ns = make_ns(mode, available=True, last_active=0.0)
    out = run(ns, [D] * 15)
    check(f"[{mode}] tanpa trafik -> tidak terkonfirmasi", "CONFIRMED DOS ATTACK" not in out, out)
    check(f"[{mode}] tanpa trafik -> tetap UNDER MONITORING", out[-1] == "UNDER MONITORING", out[-1])
    held = [e for e in EVENTS if e[0] == "DOS_CONFIRM_HELD"]
    check(f"[{mode}] tepat 1 event DOS_CONFIRM_HELD", len(held) == 1, EVENTS)
    check(f"[{mode}] DOS_CONFIRM_HELD membawa alasan XAI",
          held and held[0][2].get("xai_top_feature") == "rtt_ms" and held[0][2].get("reason"), held)
    # 2. Trafik muncul -> sampel DoS berikutnya langsung CONFIRMED.
    ns["_flow"]["last_active_at"] = time.monotonic()
    out2 = run(ns, [D])
    check(f"[{mode}] trafik muncul -> CONFIRMED", out2 == ["CONFIRMED DOS ATTACK"], out2)
    # 3. Dengan trafik sejak awal: CONFIRMED tepat di sampel ke-10 (perilaku lama).
    EVENTS.clear()
    ns = make_ns(mode, available=True, last_active=time.monotonic())
    out = run(ns, [D] * 10)
    check(f"[{mode}] ada trafik -> CONFIRMED di sampel 10", out.index("CONFIRMED DOS ATTACK") == 9, out)
    check(f"[{mode}] ada trafik -> tanpa event ditahan", not EVENTS, EVENTS)
    # 4. Counter nftables tak terbaca -> fail-open (perilaku lama).
    ns = make_ns(mode, available=False)
    out = run(ns, [D] * 10)
    check(f"[{mode}] counter tak terbaca -> tetap CONFIRMED", "CONFIRMED DOS ATTACK" in out, out)
    # 5. Gerbang dimatikan (ablation) -> CONFIRMED tanpa trafik.
    ns = make_ns(mode, require=False, available=True, last_active=0.0)
    out = run(ns, [D] * 10)
    check(f"[{mode}] GARDA_CONFIRM_REQUIRE_FLOW=0 -> CONFIRMED", "CONFIRMED DOS ATTACK" in out, out)
    # 6. Episode baru setelah kembali NORMAL -> event ditahan dicatat lagi.
    EVENTS.clear()
    ns = make_ns(mode, available=True, last_active=0.0)
    run(ns, [D] * 12 + [N] * 15 + [D] * 12)
    held = [e for e in EVENTS if e[0] == "DOS_CONFIRM_HELD"]
    check(f"[{mode}] 2 episode -> 2 event ditahan", len(held) == 2, EVENTS)
    # 7. Pemulihan setelah serangan sah tetap berjalan.
    ns = make_ns(mode, available=True, last_active=time.monotonic())
    out = run(ns, [D] * 12 + [N] * 6)
    check(f"[{mode}] serangan sah lalu pulih -> NORMAL", out[-1] == "NORMAL" and "RECOVERY MONITORING" in out, out)

# 8. Mode consecutive: SUSPICIOUS saat monitoring tetap mereset (perilaku lama).
ns = make_ns("consecutive", available=True, last_active=0.0)
out = run(ns, [D] * 11 + [S])
check("[consecutive] SUSPICIOUS mereset ke NORMAL", ns["IDS_STATE"] == "NORMAL", (out, ns["IDS_STATE"]))

print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
sys.exit(0 if ok else 1)
