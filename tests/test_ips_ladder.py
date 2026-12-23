#!/usr/bin/env python3
"""Uji offline IPS + tangga blokir di server.py (tanpa Flask/model/nftables).
Fungsi IPS diambil apa adanya dari server.py via ast, lalu dijalankan dengan
nftables tiruan dan jam tiruan.
usage: test_ips_ladder.py <server.py> <folder edge-server>"""
import ast
import logging
import os
import re
import sys
import tempfile
import threading
import types

src = open(sys.argv[1], encoding="utf-8").read()
sys.path.insert(0, os.path.abspath(sys.argv[2]))
import garda_offenders as go  # noqa: E402

tree = ast.parse(src)
WANT = {"_block_commands", "ips_activate_block", "ips_block_info", "ips_process_state"}
code = "\n\n".join(ast.get_source_segment(src, n) for n in tree.body
                   if isinstance(n, ast.FunctionDef) and n.name in WANT)
assert code.count("\ndef ") + code.startswith("def ") >= 4, "fungsi tidak lengkap"
logging.disable(logging.CRITICAL)

ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)))
    ok = ok and bool(cond)


class Clock:
    t = 50_000.0


CLK = Clock()
ELEM_RE = re.compile(r"^(add|delete) element inet \S+ (\S+) \{ (\S+)(?: timeout (\d+)s)? \}$")


class FakeNft:
    """Set nftables dengan timeout per elemen, waktu dari jam tiruan."""

    def __init__(self):
        self.sets = {"blocked_attackers": {}, "cooldown_guard": {}}
        self.batches = []
        self.fail = False

    def batch(self, commands):
        self.batches.append(list(commands))
        if self.fail:
            return types.SimpleNamespace(returncode=1, stderr="simulasi gagal")
        for c in commands:
            m = ELEM_RE.match(c)
            assert m, c
            op, s, ip, to = m.groups()
            if op == "add":
                if not self.active(s, ip):
                    self.sets[s][ip] = CLK.t + int(to)
            else:
                self.sets[s].pop(ip, None)
        return types.SimpleNamespace(returncode=0, stderr="")

    def active(self, s, ip="10.200.0.2"):
        exp = self.sets[s].get(ip)
        return exp is not None and exp > CLK.t

    def timeout_left(self, s, ip="10.200.0.2"):
        return round(self.sets[s][ip] - CLK.t)


def make_ns(ladder=(60, 600, 3600)):
    nft = FakeNft()
    tmp = tempfile.mkdtemp()
    ledger = go.OffenderLedger(os.path.join(tmp, "offenders.json"), ladder, 86400, clock=lambda: CLK.t)
    fake_time = types.SimpleNamespace(monotonic=lambda: CLK.t, time=lambda: CLK.t)
    ns = {
        "logging": logging, "time": fake_time,
        "IPS_ENABLED": True, "IPS_ATTACKER_IP": "10.200.0.2", "IPS_PROTECTED_IP": "192.168.1.76",
        "IPS_NFT_TABLE": "ids_ips_auto", "IPS_NFT_SET": "blocked_attackers", "IPS_RECENT_SET": "cooldown_guard",
        "IPS_BLOCK_SECONDS": 60, "IPS_COOLDOWN_SECONDS": 300, "IPS_REFRESH_SECONDS": 10,
        "IPS_ATTACK_THRESHOLD": 20, "IPS_REPEAT_THRESHOLD": 1, "IPS_OFFENDER_WINDOW_SECONDS": 86400,
        "IPS_BLOCK_LADDER": tuple(ladder), "OFFENDERS": ledger,
        "ips_lock": threading.Lock(), "ips_counter_lock": threading.Lock(),
        "IPS_IGNORE_ACTIVE": False, "IPS_IGNORE_CASE_ID": None, "IPS_ATTACK_COUNTER": 0,
        "IPS_BLOCK_TRIGGERED": False, "ips_last_action": "IDLE", "ips_last_refresh": 0.0,
        "ips_current_strike": 0, "ips_current_block_seconds": ladder[0],
        "_nft_batch": nft.batch,
        "ips_get_block_status": lambda: nft.active("blocked_attackers"),
        "ips_get_set_status": lambda name: nft.active(name),
    }
    exec(code, ns)
    return ns, nft, ledger


IP = "10.200.0.2"
ATK = "DOS ATTACK IN PROGRESS"


def attack(ns, samples, dt=0.5):
    for _ in range(samples):
        ns["ips_process_state"](ATK, IP)
        CLK.t += dt


def quiet(ns, seconds, dt=0.5):
    ns["ips_process_state"]("NORMAL", IP)
    CLK.t += seconds


# ---- Skenario serangan putus-sambung (pulsing) dengan tangga default
ns, nft, led = make_ns()
attack(ns, 19)
check("19 sampel: belum diblokir (ambang 20)", not nft.active("blocked_attackers"))
attack(ns, 1)
check("sampel ke-20: blokir pertama", nft.active("blocked_attackers") and ns["ips_last_action"] == "BLOCKED")
check("blokir pertama 60 s", nft.timeout_left("blocked_attackers") == 60, nft.sets)
check("memori pelaku = 60 + 300 s", nft.timeout_left("cooldown_guard") == 360, nft.sets)
check("pelanggaran ke-1 tercatat", led.strikes(IP) == 1 and ns["ips_current_strike"] == 1)
info = ns["ips_block_info"]()
check("info blokir: 60 s, berikutnya 600 s", info["block_seconds"] == 60 and info["next_block_seconds"] == 600
      and info["block_ladder"] == "60,600,3600", info)

attack(ns, 30)   # 15 detik serangan berlanjut -> perpanjangan
check("perpanjangan memakai durasi sama (60 s)", nft.timeout_left("blocked_attackers") in range(50, 61),
      nft.timeout_left("blocked_attackers"))
check("perpanjangan bukan pelanggaran baru", led.strikes(IP) == 1 and ns["ips_last_action"] == "BLOCK_REFRESHED")

quiet(ns, 120)   # penyerang diam 2 menit: blokir 60 s habis, memori 360 s masih ada
check("blokir lama sudah habis", not nft.active("blocked_attackers"))
check("memori pelaku masih aktif", nft.active("cooldown_guard"))
attack(ns, 1)
check("pulsa ke-2: langsung diblokir di sampel pertama", nft.active("blocked_attackers"))
check("pulsa ke-2: blokir naik ke 10 menit", nft.timeout_left("blocked_attackers") == 600,
      nft.timeout_left("blocked_attackers"))
check("pulsa ke-2: memori 600 + 300 s", nft.timeout_left("cooldown_guard") == 900)
check("pelanggaran ke-2 tercatat", led.strikes(IP) == 2 and ns["ips_current_strike"] == 2)

quiet(ns, 300)   # diam 5 menit (blokir 10 menit masih berjalan)
check("diam 5 menit: masih diblokir (celah pulsing tertutup)", nft.active("blocked_attackers"))
attack(ns, 25)   # pulsa ke-3 saat blokir aktif -> kelanjutan, bukan pelanggaran baru
check("pulsa saat blokir aktif: tidak menambah pelanggaran", led.strikes(IP) == 2, led.strikes(IP))
check("pulsa saat blokir aktif: tetap 10 menit", nft.timeout_left("blocked_attackers") in range(590, 601),
      nft.timeout_left("blocked_attackers"))

quiet(ns, 2000)  # blokir & memori habis (600 + 300 s)
check("setelah lama diam: blokir & memori habis", not nft.active("blocked_attackers") and not nft.active("cooldown_guard"))
attack(ns, 19)
check("memori habis: kembali butuh 20 sampel", not nft.active("blocked_attackers"))
attack(ns, 1)
check("pelanggaran ke-3: blokir 1 jam", nft.timeout_left("blocked_attackers") == 3600,
      nft.timeout_left("blocked_attackers"))
check("pelanggaran ke-3 tercatat", led.strikes(IP) == 3)

# ---- IGNORE aktif: tidak ada blokir baru, tidak ada pelanggaran
ns, nft, led = make_ns()
ns["IPS_IGNORE_ACTIVE"] = True
attack(ns, 30)
check("IGNORE aktif: tidak diblokir", not nft.active("blocked_attackers") and led.strikes(IP) == 0)

# ---- nft gagal: pelanggaran tidak dicatat
ns, nft, led = make_ns()
nft.fail = True
attack(ns, 20)
check("nft gagal: tidak ada pelanggaran tercatat", led.strikes(IP) == 0 and ns["ips_last_action"] == "ERROR_BLOCK",
      ns["ips_last_action"])
nft.fail = False
attack(ns, 1)
check("nft pulih: blokir dicoba lagi, pelanggaran ke-1 (60 s)", led.strikes(IP) == 1
      and nft.timeout_left("blocked_attackers") == 60)

# ---- Tangga "60" = perilaku lama (ablation)
ns, nft, led = make_ns(ladder=(60,))
attack(ns, 20)
quiet(ns, 120)
attack(ns, 1)
check("tangga '60': pelanggaran ke-2 tetap 60 s", nft.timeout_left("blocked_attackers") == 60
      and led.strikes(IP) == 2)

# ---- IP lain tidak pernah diblokir
ns, nft, led = make_ns()
for _ in range(30):
    ns["ips_process_state"](ATK, "unknown")
check("IP tidak dikenal: tidak diblokir", not nft.active("blocked_attackers") and led.strikes("unknown") == 0)

# ---- perintah nft tetap satu transaksi atomik (add, delete, add)
ns, nft, led = make_ns()
attack(ns, 20)
first = nft.batches[0]
check("blokir = satu batch 6 perintah", len(first) == 6 and "timeout 60s" in first[0], first)

print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
sys.exit(0 if ok else 1)
