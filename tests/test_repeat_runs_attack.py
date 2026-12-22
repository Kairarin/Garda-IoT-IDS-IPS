#!/usr/bin/env python3
"""Uji penambahan garda-repeat-runs: pilih skrip serangan (--attack) dan mode
dataset tanpa blokir (--no-block / require_block=False). Tanpa jaringan.
usage: test_repeat_runs_attack.py <path garda-repeat-runs>"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import types

SCRIPT = sys.argv[1] if len(sys.argv) > 1 else "deploy/scripts/garda-repeat-runs"
loader = importlib.machinery.SourceFileLoader("garda_repeat_runs", SCRIPT)
spec = importlib.util.spec_from_loader("garda_repeat_runs", loader)
R = importlib.util.module_from_spec(spec)
loader.exec_module(R)

FAILS = []


def check(name, cond, info=""):
    print(f"  [{'OK' if cond else 'GAGAL'}]   {name}")
    if not cond:
        FAILS.append((name, info))


# ---------------------------------------------------------------------------
print("1. Peta skrip serangan")
check("dos -> dos_attack.py", R.ATTACK_SCRIPTS["dos"] == "dos_attack.py")
check("syn -> syn_flood.py", R.ATTACK_SCRIPTS["syn"] == "syn_flood.py")
check("slowloris -> slowloris.py", R.ATTACK_SCRIPTS["slowloris"] == "slowloris.py")

# ---------------------------------------------------------------------------
print("2. Batch mengatur skrip serangan pada env sesuai --attack")


def make_batch(attack="dos", no_block=False):
    args = types.SimpleNamespace(attack=attack, no_block=no_block)
    env = types.SimpleNamespace()        # env tiruan minimal
    return R.Batch(env, args, "/tmp/garda_x", []), env


b, env = make_batch("syn")
check("attack_script = syn_flood.py", b.attack_script == "syn_flood.py")
check("env.attack_script diset", env.attack_script == "syn_flood.py")
b2, env2 = make_batch("slowloris")
check("slowloris wired", b2.attack_script == "slowloris.py" and env2.attack_script == "slowloris.py")
b3, env3 = make_batch()                  # bawaan = dos
check("bawaan dos_attack.py", b3.attack_script == "dos_attack.py")

# ---------------------------------------------------------------------------
print("3. PiEnv.spawn_attack memanggil skrip yang dipilih (Popen ditiru)")
tmp = tempfile.mkdtemp(prefix="garda_rra_")
os.makedirs(os.path.join(tmp, "log"))
captured = {}


class FakePopen:
    def __init__(self, cmd, **kw):
        captured["cmd"] = cmd
        self.stdout = iter([])            # pump langsung selesai

    def wait(self, timeout=None):
        return 0


orig_popen = R.subprocess.Popen
R.subprocess.Popen = FakePopen
try:
    pe = R.PiEnv(log_dir=os.path.join(tmp, "log"), live_dir="/live")
    pe.attack_script = "slowloris.py"
    pe.spawn_attack(["--duration", "60"])
finally:
    R.subprocess.Popen = orig_popen
check("perintah memanggil /live/slowloris.py", os.path.join("/live", "slowloris.py") in captured["cmd"], captured.get("cmd"))
check("perintah memakai --yes", "--yes" in captured["cmd"])
check("perintah lewat namespace ids-attacker", "ids-attacker" in captured["cmd"])

# ---------------------------------------------------------------------------
print("4. judge_run require_block: run tanpa AUTO_BLOCK sah di mode dataset")
s, e = 1000.0, 1080.0
events = [
    {"timestamp_unix": s, "event_name": "LABEL_CHANGED", "label": "dos", "run_id": "RID"},
    {"timestamp_unix": e, "event_name": "LABEL_CHANGED", "label": "normal", "run_id": "RID"},
]
tel = [
    {"timestamp_unix": 980.0, "final_state": "NORMAL", "attack_counter": 0,
     "block_active": False, "flow_pps": 0.0, "dropped_pps": 0.0},
    {"timestamp_unix": 990.0, "final_state": "NORMAL", "attack_counter": 0,
     "block_active": False, "flow_pps": 0.0, "dropped_pps": 0.0},
    {"timestamp_unix": 998.0, "final_state": "NORMAL", "attack_counter": 0,
     "block_active": False, "flow_pps": 0.0, "dropped_pps": 0.0},
    {"timestamp_unix": 1005.0, "rf_prediction": "dos", "xgb_prediction": "dos",
     "final_state": "DOS ATTACK IN PROGRESS", "attack_counter": 5},
    {"timestamp_unix": 1010.0, "rf_prediction": "dos", "xgb_prediction": "dos",
     "final_state": "DOS ATTACK IN PROGRESS", "attack_counter": 6},
]
meta = {"duration_seconds": 80.0, "labelled": True}

res_nb = R.judge_run("RID", events, tel, meta, require_block=False)
check("mode dataset (require_block=False): SAH", res_nb["valid"] is True, res_nb["reasons"])
check("durasi terbaca 80 dtk", res_nb["duration_s"] == 80.0, res_nb.get("duration_s"))
check("first_ml_s terisi (informasional)", res_nb["first_ml_s"] == 5.0, res_nb.get("first_ml_s"))
check("confirmed_s None (tidak ada konfirmasi)", res_nb["confirmed_s"] is None)

res_b = R.judge_run("RID", events, tel, meta, require_block=True)
check("mode lama (require_block=True): TIDAK SAH", res_b["valid"] is False)
check("alasan menyebut tidak ada AUTO_BLOCK",
      any("AUTO_BLOCK" in r for r in res_b["reasons"]), res_b["reasons"])
check("alasan menyebut tidak ada DOS_CONFIRMED",
      any("DOS_CONFIRMED" in r for r in res_b["reasons"]), res_b["reasons"])

print("5. judge_run no-block tetap menolak start yang tidak bersih")
# Telemetri tepat sebelum run menunjukkan kasus IDS masih aktif.
tel_dirty = list(tel)
tel_dirty[2] = {"timestamp_unix": 998.0, "final_state": "CONFIRMED DOS ATTACK",
                "attack_counter": 10, "block_active": False, "flow_pps": 0.0, "dropped_pps": 0.0}
res_dirty = R.judge_run("RID", events, tel_dirty, meta, require_block=False)
check("start kotor tetap TIDAK SAH walau no-block", res_dirty["valid"] is False, res_dirty["reasons"])

print()
if FAILS:
    print(f"GAGAL: {len(FAILS)} cek: {FAILS}")
    sys.exit(1)
print("SEMUA LULUS")
