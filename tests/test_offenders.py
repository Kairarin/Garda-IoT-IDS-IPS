#!/usr/bin/env python3
"""Uji garda_offenders.py (tangga blokir pelaku berulang).
usage: test_offenders.py <folder edge-server>"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.abspath(sys.argv[1]))
import garda_offenders as go  # noqa: E402

ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)))
    ok = ok and bool(cond)


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


# ---- parse_ladder
check("tangga default", go.parse_ladder("") == (60, 600, 3600))
check("tangga dari teks", go.parse_ladder("60,600,3600") == (60, 600, 3600))
check("tangga satu anak = perilaku lama", go.parse_ladder("60") == (60,))
check("tangga dipaksa tidak menurun", go.parse_ladder("600,60,3600") == (600, 600, 3600))
check("tangga tidak valid -> fallback", go.parse_ladder("abc", fallback=(60,)) == (60,))
check("tangga nol/negatif -> fallback", go.parse_ladder("0,60", fallback=(60,)) == (60,))
check("komentar sisa tidak lolos", go.parse_ladder("60,600,3600 # x", fallback=(1,)) == (1,))
check("batas atas 7 hari", go.parse_ladder("60,99999999")[-1] == go.MAX_BLOCK_SECONDS)
check("durasi manusiawi", [go.human_duration(s) for s in (60, 600, 3600, 5400, 90)]
      == ["60 detik", "10 menit", "1 jam", "1 jam 30 menit", "90 detik"])

with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "sub", "offenders.json")
    clk = Clock()
    led = go.OffenderLedger(path, (60, 600, 3600), 86400, clock=clk)
    ip = "10.200.0.2"
    check("awal: 0 pelanggaran", led.strikes(ip) == 0)
    check("awal: blokir berikutnya 60 s", led.next_block(ip) == (1, 60))
    check("awal: current_block = anak tangga 1", led.current_block(ip) == (0, 60))

    n1 = led.record_block(ip, 60)
    clk.t += 400
    n2 = led.record_block(ip, led.next_block(ip)[1])
    check("pelanggaran 1 -> 60 s, 2 -> 600 s", n1 == 1 and n2 == 2 and led.current_block(ip) == (2, 600))
    clk.t += 2000
    s3, d3 = led.next_block(ip)
    led.record_block(ip, d3)
    clk.t += 5000
    s4, d4 = led.next_block(ip)
    check("pelanggaran 3 -> 1 jam, 4 tetap 1 jam (anak tangga terakhir)", (s3, d3, s4, d4) == (3, 3600, 4, 3600))
    check("file tersimpan atomik", os.path.exists(path) and not [f for f in os.listdir(os.path.dirname(path)) if f.endswith(".tmp")])

    # ---- persisten setelah restart
    led2 = go.OffenderLedger(path, (60, 600, 3600), 86400, clock=clk)
    check("catatan bertahan setelah restart", led2.strikes(ip) == 3 and led2.current_block(ip) == (3, 3600))

    # ---- jendela 24 jam: pelanggaran lama terlupakan satu per satu
    clk.t = 1_000_000.0 + 86400 + 1          # pelanggaran pertama keluar jendela
    check("setelah 24 jam pelanggaran tertua keluar", led2.strikes(ip) == 2, led2.strikes(ip))
    clk.t += 10 * 86400
    check("lama tidak menyerang -> mulai dari 60 s lagi", led2.next_block(ip) == (1, 60))

    # ---- reset
    clk.t = 1_000_000.0 + 86400 + 1          # 2 pelanggaran masih dalam jendela
    removed = led2.reset(ip)
    check("reset menghapus semua pelanggaran", removed == 2 and led2.strikes(ip) == 0, removed)
    check("reset tersimpan", go.OffenderLedger(path, clock=clk).strikes(ip) == 0)
    check("reset IP tanpa catatan aman", led2.reset("10.9.9.9") == 0)

    # ---- snapshot
    led2.record_block(ip, 60)
    snap = led2.snapshot()
    check("snapshot memuat tangga & pelaku",
          snap["ladder"] == [60, 600, 3600] and snap["offenders"][ip]["strikes"] == 1
          and snap["offenders"][ip]["next_block_seconds"] == 600, snap)
    json.dumps(snap)

    # ---- file rusak -> mulai kosong, salinan disimpan
    with open(path, "w", encoding="utf-8") as f:
        f.write("{rusak")
    led3 = go.OffenderLedger(path, clock=clk)
    check("file rusak -> mulai kosong", led3.strikes(ip) == 0 and led3.load_error)
    check("file rusak disimpan sebagai .corrupt-*", any(".corrupt-" in f for f in os.listdir(os.path.dirname(path))))

    # ---- tanpa file (path None) tetap berfungsi
    mem = go.OffenderLedger(None, (60,), clock=clk)
    mem.record_block(ip, 60)
    check("tangga '60' = blokir selalu 60 s (ablation)", mem.next_block(ip) == (2, 60))

print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
sys.exit(0 if ok else 1)
