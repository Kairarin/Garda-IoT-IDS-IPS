#!/usr/bin/env python3
"""Uji syn_flood.py tanpa mengirim paket apa pun: checksum, header IP/TCP,
pengatur laju, worker dengan pengirim tiruan, penjaga lab, dan batas argumen.
usage: test_syn_flood.py <dir berisi edge-server .py>"""
import socket
import struct
import sys
import threading

EDGE = sys.argv[1] if len(sys.argv) > 1 else "edge-server"
sys.path.insert(0, EDGE)
import syn_flood as sf   # noqa: E402

FAILS = []


def check(name, cond, info=""):
    print(f"  [{'OK' if cond else 'GAGAL'}]   {name}")
    if not cond:
        FAILS.append((name, info))


# ---------------------------------------------------------------------------
print("1. Checksum Internet (nilai tetap + sifat)")
check("checksum(0xffff)=0", sf.checksum(b"\xff\xff") == 0)
check("checksum(0x4500)=0xBAFF", sf.checksum(b"\x45\x00") == 0xBAFF, hex(sf.checksum(b"\x45\x00")))
# Checksum atas data + checksum-nya sendiri harus 0.
d = b"\x01\x02\x03\x04\x05\x06"
chk = sf.checksum(d)
check("data+checksum -> 0", sf.checksum(d + struct.pack("!H", chk)) == 0)

# ---------------------------------------------------------------------------
print("2. Header IPv4")
ip = sf.build_ip_header("10.200.0.2", "192.168.1.76", 20, ident=0xABCD)
check("panjang 20 byte", len(ip) == 20)
check("version+IHL = 0x45", ip[0] == 0x45)
check("protocol = TCP(6)", ip[9] == socket.IPPROTO_TCP)
check("total length = 40", struct.unpack("!H", ip[2:4])[0] == 40)
check("src benar", socket.inet_ntoa(ip[12:16]) == "10.200.0.2")
check("dst benar", socket.inet_ntoa(ip[16:20]) == "192.168.1.76")
check("checksum IP valid (sum=0)", sf.checksum(ip) == 0)

# ---------------------------------------------------------------------------
print("3. Segmen TCP SYN")
tcp = sf.build_tcp_syn("10.200.0.2", "192.168.1.76", 40000, 80, seq=0x12345678)
check("panjang 20 byte", len(tcp) == 20)
sp, dp = struct.unpack("!HH", tcp[0:4])
check("src port", sp == 40000)
check("dst port", dp == 80)
check("data offset = 5 words (0x50)", tcp[12] == 0x50)
check("flag hanya SYN (0x02)", tcp[13] == 0x02)
check("checksum TCP valid", sf.tcp_checksum_valid("10.200.0.2", "192.168.1.76", tcp))

print("4. Paket SYN utuh")
pkt = sf.build_syn_packet("10.200.0.2", "192.168.1.76", 40000, 80, 0x1, 0x2)
check("40 byte (20 IP + 20 TCP)", len(pkt) == 40)
check("IP checksum valid", sf.checksum(pkt[:20]) == 0)
check("TCP checksum valid", sf.tcp_checksum_valid("10.200.0.2", "192.168.1.76", pkt[20:]))

# ---------------------------------------------------------------------------
print("5. Pacer membatasi laju dengan jam tiruan")
sleeps = []
clock_t = [0.0]
pacer = sf.Pacer(rate_pps=100, clock=lambda: clock_t[0], sleep=lambda s: sleeps.append(s))
pacer.wait()                 # pertama: tidak tidur
pacer.wait()                 # jam belum maju -> harus tidur ~0.01 (1/100)
check("rate 100 -> interval 0.01", abs(pacer.interval - 0.01) < 1e-9)
check("wait kedua menidurkan ~interval", sleeps and abs(sleeps[-1] - 0.01) < 1e-9, sleeps)
p0 = sf.Pacer(rate_pps=0)
p0.wait()
check("rate 0 -> tanpa tidur (no-op)", p0.interval == 0.0)

# ---------------------------------------------------------------------------
print("6. Worker memakai pengirim tiruan (tanpa raw socket)")


class FakeSender:
    def __init__(self, stop_event, stop_after=5):
        self.packets = []
        self.stop_event = stop_event
        self.stop_after = stop_after

    def send(self, packet, dst_ip, dst_port):
        self.packets.append((packet, dst_ip, dst_port))
        if len(self.packets) >= self.stop_after:
            self.stop_event.set()


stop = threading.Event()
pause = threading.Event()
stats = sf.Stats()
sender = FakeSender(stop, stop_after=5)
sf.worker(sender, "10.200.0.2", "192.168.1.76", 80, rate_pps=100000,
          stop_event=stop, pause_event=pause, stats=stats)
check("worker mengirim >= 5 paket", len(sender.packets) >= 5, len(sender.packets))
check("stats.sent terhitung", stats.sent >= 5, stats.sent)
pkt0, dip, dport = sender.packets[0]
check("paket worker 40 byte ke port target", len(pkt0) == 40 and dport == 80)
check("paket worker: checksum TCP valid", sf.tcp_checksum_valid("10.200.0.2", "192.168.1.76", pkt0[20:]))
# Port sumber diacak -> setidaknya dua nilai berbeda dari beberapa paket.
src_ports = {struct.unpack("!H", p[20:22])[0] for p, _, _ in sender.packets}
check("port sumber diacak", len(src_ports) >= 2, src_ports)

# ---------------------------------------------------------------------------
print("7. Penjaga lab lewat main(): tolak publik, terima default (dry-run)")


def main_exits(argv):
    try:
        sf.main(argv)
        return None
    except SystemExit as e:
        return e.code


check("main --dry-run default (ESP32) -> 0", sf.main(["--dry-run", "--yes"]) == 0)
code = main_exits(["--dry-run", "--target", "8.8.8.8"])
check("main --dry-run target publik -> keluar (SystemExit)", code is not None and code != 0, code)

print("8. Batas argumen ditolak")
check("--rate 0 ditolak", main_exits(["--dry-run", "--rate", "0"]) is not None)
check("--rate > maks ditolak", main_exits(["--dry-run", "--rate", str(sf.MAX_RATE_PPS + 1)]) is not None)
check("--duration 0 ditolak", main_exits(["--dry-run", "--duration", "0"]) is not None)
check("--workers > maks ditolak", main_exits(["--dry-run", "--workers", str(sf.MAX_WORKERS + 1)]) is not None)
check("--port 70000 ditolak", main_exits(["--dry-run", "--port", "70000"]) is not None)
check("--pulse bentuk salah ditolak", main_exits(["--dry-run", "--pulse", "abc"]) is not None)

print()
if FAILS:
    print(f"GAGAL: {len(FAILS)} cek: {FAILS}")
    sys.exit(1)
print("SEMUA LULUS")
