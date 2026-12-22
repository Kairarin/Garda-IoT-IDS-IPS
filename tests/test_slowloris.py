#!/usr/bin/env python3
"""Uji slowloris.py tanpa jaringan: permintaan HTTP sepotong, header tetesan,
pengelola koneksi dengan socket tiruan (termasuk koneksi putus & sambung
ulang), loop run dengan jam tiruan, penjaga lab, dan batas argumen.
usage: test_slowloris.py <dir berisi edge-server .py>"""
import random
import sys

EDGE = sys.argv[1] if len(sys.argv) > 1 else "edge-server"
sys.path.insert(0, EDGE)
import slowloris as sl   # noqa: E402

FAILS = []


def check(name, cond, info=""):
    print(f"  [{'OK' if cond else 'GAGAL'}]   {name}")
    if not cond:
        FAILS.append((name, info))


# ---------------------------------------------------------------------------
print("1. Permintaan awal sengaja BELUM selesai")
req = sl.initial_request("/", "192.168.1.76", random.Random(1))
check("diawali GET", req.startswith(b"GET /"))
check("memuat Host", b"Host: 192.168.1.76" in req)
check("TIDAK diakhiri CRLF CRLF (belum selesai)", not req.endswith(b"\r\n\r\n"))
check("tetesan header diakhiri CRLF", sl.keepalive_line(random.Random(1)).endswith(b"\r\n"))
check("tetesan header bukan baris kosong", sl.keepalive_line(random.Random(1)).startswith(b"X-a"))

# ---------------------------------------------------------------------------
print("2. Pengelola koneksi dengan socket tiruan")


class FakeSock:
    def __init__(self, die_after=None):
        self.sent = []
        self.closed = False
        self.die_after = die_after   # gagal sendall setelah N panggilan

    def sendall(self, data):
        if self.die_after is not None and len(self.sent) >= self.die_after:
            raise OSError("peer reset")
        self.sent.append(data)

    def close(self):
        self.closed = True


made = []


def factory_ok():
    s = FakeSock()
    made.append(s)
    return s


eng = sl.Slowloris("192.168.1.76", 80, "/", "192.168.1.76", n_connections=5, interval=1,
                   socket_factory=factory_ok, logfn=lambda *a: None)
eng.ensure_connections()
check("membuka tepat n koneksi", len(eng.socks) == 5 and eng.opened == 5, (len(eng.socks), eng.opened))
check("tiap koneksi mengirim permintaan awal (belum selesai)",
      all(s.sent and not s.sent[0].endswith(b"\r\n\r\n") for s in eng.socks))
eng.drip()
check("drip mengirim satu tetesan ke tiap koneksi", all(len(s.sent) == 2 for s in eng.socks))
check("hitung tetesan = jumlah koneksi", eng.keepalives == 5, eng.keepalives)

print("3. Koneksi mati dibuang lalu disambung ulang")
# socket pertama akan gagal pada sendall berikutnya.
eng.socks[0].die_after = len(eng.socks[0].sent)
before_opened = eng.opened
eng.drip()
check("satu koneksi putus terhitung", eng.dropped == 1, eng.dropped)
check("koneksi hidup turun jadi 4 setelah drip", len(eng.socks) == 4, len(eng.socks))
eng.ensure_connections()
check("ensure menyambung ulang ke n", len(eng.socks) == 5, len(eng.socks))
check("opened bertambah saat menyambung ulang", eng.opened == before_opened + 1, (before_opened, eng.opened))

print("4. close_all menutup semua socket")
socks_snapshot = list(eng.socks)
eng.close_all()
check("semua socket ditutup", all(s.closed for s in socks_snapshot) and eng.socks == [])

# ---------------------------------------------------------------------------
print("5. run() dengan jam & tidur tiruan: menetes sesuai interval")


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += max(s, 0.0001)


drips = {"n": 0}
fc = FakeClock()
made2 = []


def factory2():
    s = FakeSock()
    made2.append(s)
    return s


eng2 = sl.Slowloris("192.168.1.76", 80, "/", "192.168.1.76", n_connections=3, interval=1.0,
                    socket_factory=factory2, clock=fc.now, sleep=fc.sleep,
                    logfn=lambda *a: None, poll=0.2)
_orig_drip = eng2.drip


def counting_drip():
    drips["n"] += 1
    _orig_drip()


eng2.drip = counting_drip
eng2.run(duration=3.0)   # ~3 interval
check("membuka 3 koneksi di awal", made2 and eng2.opened >= 3, eng2.opened)
check("menetes ~3 kali dalam 3 detik (interval 1 s)", 2 <= drips["n"] <= 4, drips["n"])

# ---------------------------------------------------------------------------
print("6. Penjaga lab lewat main() + dry-run")


def main_exits(argv):
    try:
        return sl.main(argv)
    except SystemExit as e:
        return ("exit", e.code)


check("main --dry-run default (ESP32) -> 0", sl.main(["--dry-run", "--yes"]) == 0)
r = main_exits(["--dry-run", "--target", "1.1.1.1"])
check("main --dry-run target publik -> keluar", isinstance(r, tuple) and r[1] not in (0, None), r)

print("7. Batas argumen ditolak")
check("--connections 0 ditolak", isinstance(main_exits(["--dry-run", "--connections", "0"]), tuple))
check("--connections > maks ditolak",
      isinstance(main_exits(["--dry-run", "--connections", str(sl.MAX_CONNECTIONS + 1)]), tuple))
check("--interval 0 ditolak", isinstance(main_exits(["--dry-run", "--interval", "0"]), tuple))
check("--duration 0 ditolak", isinstance(main_exits(["--dry-run", "--duration", "0"]), tuple))
check("--path tanpa / ditolak", isinstance(main_exits(["--dry-run", "--path", "x"]), tuple))

print()
if FAILS:
    print(f"GAGAL: {len(FAILS)} cek: {FAILS}")
    sys.exit(1)
print("SEMUA LULUS")
