#!/usr/bin/env python3
"""Uji aturan perpanjangan blokir watchdog (GARDA_BLOCK_EXTEND_SAMPLES).

ips_watchdog_loop diambil apa adanya dari server.py (ast) lalu dijalankan dengan
counter nftables tiruan dan jam tiruan. Pola dropped pps meniru run 22-12-2026:
serangan ~15 pps terus-menerus, lalu lonjakan retransmisi 5,9 pps di satu sampel.
usage: test_watchdog_extend.py <server.py>
"""
import ast
import logging
import sys
import threading
import types

src = open(sys.argv[1], encoding="utf-8").read()
tree = ast.parse(src)
fn = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "ips_watchdog_loop"]
assert fn, "ips_watchdog_loop tidak ditemukan"
code = ast.get_source_segment(src, fn[0])
assert "IPS_EXTEND_SAMPLES" in code, "aturan sampel berturut-turut belum ada di watchdog"
logging.disable(logging.CRITICAL)
ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)))
    ok = ok and bool(cond)


class Stop(Exception):
    pass


def run(drop_seq, samples_needed, ignore=False, block_active=lambda t: True, start_action="BLOCKED"):
    """Jalankan watchdog untuk urutan dropped pps per sampel (tiap sampel 2 dtk)."""
    clock = {"t": 1000.0}
    seq = list(drop_seq)
    state = {"obs": 0, "drop": 0, "i": -1}
    calls, events = [], []

    def sleep(sec):
        state["i"] += 1
        if state["i"] > len(seq):
            raise Stop()
        clock["t"] += sec

    def counters():
        i = state["i"]
        if i >= 1:
            pps = seq[i - 1]
            state["drop"] += int(round(pps * 2.0))
            state["obs"] += int(round(pps * 2.0))
        return {"garda_observe": state["obs"], "garda_drop": state["drop"]}

    ns = {}

    def activate(ip, refresh=False):
        calls.append((round(clock["t"] - 1000.0, 1), refresh))
        ns["ips_last_refresh"] = clock["t"]
        return True

    ns.update({
        "time": types.SimpleNamespace(sleep=sleep, monotonic=lambda: clock["t"]),
        "logging": logging, "IPS_WATCHDOG_SECONDS": 2.0, "_nft_rule_counters": counters,
        "_flow_lock": threading.Lock(),
        "_flow": {"observe_pps": 0.0, "drop_pps": 0.0, "last_active_at": 0.0, "available": False},
        "FLOW_MIN_PPS": 5.0, "IPS_ENABLED": True, "ips_counter_lock": threading.Lock(),
        "IPS_IGNORE_ACTIVE": ignore, "ips_lock": threading.Lock(), "ips_last_action": start_action,
        "ips_get_block_status": lambda: block_active(clock["t"] - 1000.0),
        "IPS_MAX_BLOCK_SECONDS": 3600, "ips_last_refresh": 1000.0, "IPS_REFRESH_SECONDS": 10,
        "ips_activate_block": activate, "IPS_ATTACKER_IP": "10.200.0.2", "IPS_PROTECTED_IP": "192.168.1.76",
        "ips_block_info": lambda: {"block_seconds": 600, "offender_strike": 2},
        "emit_event": lambda name, case, **kw: events.append((name, kw)),
        "GARDA": types.SimpleNamespace(block_case_id=lambda: "C2"),
        "IPS_EXTEND_SAMPLES": samples_needed, "_extend_stats": {"ignored_bursts": 0},
    })
    exec(code, ns)
    try:
        ns["ips_watchdog_loop"]()
    except Stop:
        pass
    return calls, events, ns


ATTACK = [15.0] * 30                     # 60 dtk serangan: paket dibuang terus


def t_of(k):
    """Waktu (dtk sejak blokir) saat sampel ke-k dari urutan dibaca watchdog."""
    return 2.0 * k + 4.0
IDLE = [0.0] * 10
BURST1 = [5.91]                          # retransmisi: satu sampel
BURST2 = [6.0, 6.0]                      # dua sampel berturut-turut

# ---- Aturan baru (2 sampel)
calls, events, ns = run(ATTACK + IDLE + BURST1 + IDLE + BURST2 + IDLE, 2)
attack_calls = [c for c in calls if c[0] <= 62]
check("serangan terus-menerus tetap memperpanjang blokir", len(attack_calls) >= 5, calls)
check("perpanjangan pertama tidak tertunda (<= 12 dtk setelah blokir)", attack_calls and attack_calls[0][0] <= 12.0, calls)
t_burst1 = t_of(len(ATTACK) + len(IDLE))
check("lonjakan 1 sampel (retransmisi) TIDAK memperpanjang", not any(abs(c[0] - t_burst1) < 0.1 for c in calls), calls)
check("lonjakan 1 sampel tercatat sebagai diabaikan", ns["_extend_stats"]["ignored_bursts"] == 1, ns["_extend_stats"])
t_burst2_end = t_of(len(ATTACK) + 2 * len(IDLE) + 1 + 1)
check("lonjakan 2 sampel berturut-turut tetap memperpanjang", any(abs(c[0] - t_burst2_end) < 0.1 for c in calls), calls)
ext = [kw for name, kw in events if name == "BLOCK_EXTENDED"]
check("event BLOCK_EXTENDED memuat consecutive_samples >= 2", ext and all(kw["consecutive_samples"] >= 2 for kw in ext), ext)

# ---- Ablation: 1 sampel = perilaku lama
calls1, events1, ns1 = run(ATTACK + IDLE + BURST1 + IDLE, 1)
check("GARDA_BLOCK_EXTEND_SAMPLES=1: lonjakan 1 sampel memperpanjang (perilaku lama)",
      any(abs(c[0] - t_burst1) < 0.1 for c in calls1), calls1)
check("ablation: tidak ada lonjakan yang dihitung diabaikan", ns1["_extend_stats"]["ignored_bursts"] == 0)

# ---- Pola run 2 (22-12): serangan berhenti, lonjakan di umur ~79 dtk dan ~159 dtk
run2 = [15.0] * 37 + [0.99] + [0.0] * 1 + [5.87] + [0.0] * 39 + [5.91] + [0.0] * 5
calls2, _, ns2 = run(run2, 2)
last_attack_t = t_of(36)
check("pola run 2: tidak ada perpanjangan setelah serangan berhenti",
      all(c[0] <= last_attack_t + 0.1 for c in calls2), calls2)
check("pola run 2: dua lonjakan diabaikan", ns2["_extend_stats"]["ignored_bursts"] == 2, ns2["_extend_stats"])

# ---- IGNORE aktif / blokir sudah habis: tidak pernah memperpanjang
calls3, _, _ = run(ATTACK, 2, ignore=True)
check("IGNORE aktif: tidak memperpanjang", not calls3, calls3)
calls4, _, ns4 = run(ATTACK, 2, block_active=lambda t: t < 20.0)
check("blokir habis di nftables: berhenti memperpanjang", all(c[0] < 20.0 for c in calls4)
      and ns4["ips_last_action"] == "BLOCK_EXPIRED", (calls4, ns4["ips_last_action"]))
calls5, _, _ = run(ATTACK, 2, start_action="IDLE")
check("tanpa blokir aktif: watchdog tidak memblokir", not calls5, calls5)

print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
sys.exit(0 if ok else 1)
