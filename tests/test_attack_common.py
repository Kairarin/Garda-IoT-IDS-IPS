#!/usr/bin/env python3
"""Uji garda_attack_common.py: penjaga sasaran lab, run_id, klien IDS
(registrasi + label) dengan sesi tiruan, dan penyimpanan ringkasan.
Tidak menyentuh jaringan. usage: test_attack_common.py <dir berisi edge-server .py>"""
import os
import sys
import tempfile

EDGE = sys.argv[1] if len(sys.argv) > 1 else "edge-server"
sys.path.insert(0, EDGE)
import garda_attack_common as c   # noqa: E402

FAILS = []


def check(name, cond, info=""):
    print(f"  [{'OK' if cond else 'GAGAL'}]   {name}")
    if not cond:
        FAILS.append((name, info))


def gai(host):  # resolver tiruan gaya getaddrinfo: pakai host apa adanya
    return [(2, 1, 6, "", (host, 0))]


# ---------------------------------------------------------------------------
print("1. Penjaga sasaran: izinkan testbed, tolak publik & di luar daftar")
ALLOW = c._as_networks(["192.168.1.76", "10.200.0.0/24"])


def allowed(host):
    try:
        c.assert_lab_target(host, allow_networks=ALLOW, resolver=gai)
        return True
    except c.LabTargetError:
        return False


check("ESP32 192.168.1.76 diizinkan", allowed("192.168.1.76"))
check("attacker 10.200.0.2 diizinkan (dalam /24)", allowed("10.200.0.2"))
check("Pi 192.168.1.19 ditolak (di luar daftar)", not allowed("192.168.1.19"))
check("publik 8.8.8.8 ditolak", not allowed("8.8.8.8"))
check("publik 1.1.1.1 ditolak", not allowed("1.1.1.1"))

print("2. Alamat publik ditolak walau ada di daftar (lapis kedua)")
allow_public = c._as_networks(["8.8.8.8"])
try:
    c.assert_lab_target("8.8.8.8", allow_networks=allow_public, resolver=gai)
    pub_ok = True
except c.LabTargetError as e:
    pub_ok = False
    msg = str(e)
check("publik tetap ditolak walau di-allowlist", not pub_ok)
check("alasan menyebut publik/global", "publik" in msg or "global" in msg)

print("3. Daftar lab bawaan selalu memuat ESP32")
os.environ.pop("GARDA_LAB_TARGETS", None)
os.environ["GARDA_ESP32_IP"] = "192.168.1.76"
nets = c.lab_allow_networks()
check("daftar bawaan tidak kosong & memuat ESP32", any(__import__("ipaddress").ip_address("192.168.1.76") in n for n in nets))

# ---------------------------------------------------------------------------
print("4. run_id berformat waktu + hex")
rid = c.make_run_id()
import re
check("format run_id YYYYmmdd-HHMMSS-xxxxxx", bool(re.match(r"\d{8}-\d{6}-[0-9a-f]{6}$", rid)), rid)
check("dua run_id berbeda", c.make_run_id() != c.make_run_id())


# ---------------------------------------------------------------------------
print("5. IdsClient.register: cocok, tidak cocok, dan gagal")


class FakeResp:
    def __init__(self, status=200, payload=None, text=""):
        self.status_code = status
        self._payload = payload or {}
        self.text = text

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, resp_map):
        self.resp_map = resp_map     # path-suffix -> FakeResp atau Exception
        self.calls = []

    def post(self, url, headers=None, json=None, timeout=None):
        self.calls.append({"url": url, "headers": headers, "json": json})
        for suffix, resp in self.resp_map.items():
            if url.endswith(suffix):
                if isinstance(resp, Exception):
                    raise resp
                return resp
        raise AssertionError(f"url tak terduga: {url}")


logs = []
good = FakeSession({"/register-test-client": FakeResp(200, {"ok": True, "attacker_ip": "10.200.0.2", "expires_in": 180})})
cli = c.IdsClient(server_url="http://x:5000", token="T", expected_ip="10.200.0.2", session=good, log=logs.append)
check("register cocok -> True", cli.register() is True)
check("header token terkirim", good.calls[0]["headers"] == {"X-IDS-Test-Token": "T"})

bad_ip = FakeSession({"/register-test-client": FakeResp(200, {"ok": True, "attacker_ip": "10.9.9.9", "expires_in": 180})})
check("register IP tidak cocok -> False",
      c.IdsClient(session=bad_ip, token="T", expected_ip="10.200.0.2", log=logs.append).register() is False)

import requests as _rq
err = FakeSession({"/register-test-client": _rq.RequestException("boom")})
check("register error jaringan -> False",
      c.IdsClient(session=err, token="T", log=logs.append).register() is False)

# ---------------------------------------------------------------------------
print("6. IdsClient.set_label: hanya normal/dos, scenario diteruskan di body")
sess = FakeSession({"/setlabel": FakeResp(200, {"status": "ok", "label": "dos"})})
cli = c.IdsClient(server_url="http://x:5000", token="T", session=sess, log=logs.append)
ok = cli.set_label("dos", "RID1", "syn-flood-300pps")
body = sess.calls[-1]["json"]
check("set_label 200 -> True", ok is True)
check("body membawa label=dos", body["label"] == "dos")
check("body membawa run_id", body["run_id"] == "RID1")
check("body membawa scenario jenis serangan", body["scenario"] == "syn-flood-300pps")

sess2 = FakeSession({"/setlabel": FakeResp(400, {}, text="Label harus 'normal' atau 'dos'")})
check("set_label ditolak -> False",
      c.IdsClient(session=sess2, token="T", log=logs.append).set_label("dos", "RID", "x") is False)

# ---------------------------------------------------------------------------
print("7. save_summary menulis runs/<run_id>.json")
tmp = tempfile.mkdtemp(prefix="garda_common_test_")
path = c.save_summary({"run_id": "RID9", "attack": "syn-flood"}, here=tmp, run_id="RID9")
import json
check("file tersimpan di runs/", path == os.path.join(tmp, "runs", "RID9.json") and os.path.exists(path))
with open(path, encoding="utf-8") as f:
    check("isi JSON benar", json.load(f)["attack"] == "syn-flood")

print()
if FAILS:
    print(f"GAGAL: {len(FAILS)} cek: {FAILS}")
    sys.exit(1)
print("SEMUA LULUS")
