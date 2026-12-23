"""
garda_attack_common — pustaka bersama untuk skrip trafik uji GARDA-IoT
======================================================================
Dipakai oleh syn_flood.py dan slowloris.py. Berisi bagian yang sama dengan
dos_attack.py: membaca konfigurasi dari /etc/garda-iot/garda.env, registrasi
klien uji ke IDS, pemberian label ground truth (dos/normal) untuk dataset,
penanda waktu run, dan penyimpanan ringkasan ke runs/<run_id>.json.

Tambahan penting dibanding dos_attack.py: PENJAGA SASARAN (assert_lab_target).
Skrip serangan hanya boleh menembak alamat testbed sendiri. Penjaga menolak:
  * alamat publik/global (bukan RFC1918 / loopback / link-local), dan
  * alamat yang tidak ada di daftar lab yang diizinkan
    (bawaan: GARDA_ESP32_IP; bisa ditambah lewat GARDA_LAB_TARGETS).
Penjaga ini tidak bisa dimatikan lewat argumen; satu-satunya cara memperluas
sasaran adalah daftar lab di garda.env, dan sasaran publik tetap ditolak.

=======================  HANYA UNTUK LAB TERTUTUP  =======================
Semua skrip yang memakai modul ini membuat trafik uji terhadap ESP32 korban
di testbed GARDA-IoT milik sendiri (penyerang berjalan sebagai network
namespace `ids-attacker` di dalam Raspberry Pi yang sama). Tidak untuk sistem
pihak lain dan tidak untuk jaringan publik. Tujuannya satu: membuat dataset
berlabel untuk melatih dan menguji IDS/IPS.
=========================================================================
"""

import ipaddress
import json
import os
import socket
import uuid
from datetime import datetime

import requests


# =========================================================
# 1. KONFIGURASI (dibaca dari /etc/garda-iot/garda.env bila ada)
#    Sama persis dengan cara dos_attack.py membaca env.
# =========================================================

def load_env(path):
    """Baca file KEY=VALUE sederhana (komentar '#', tanda kutip dilepas)."""
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    values[k.strip()] = v.split("#", 1)[0].strip().strip('"').strip("'")
    except OSError:
        pass
    return values


_ENV_FILE = os.environ.get("GARDA_ENV_FILE", "/etc/garda-iot/garda.env")
_ENV = load_env(_ENV_FILE)


def env(key, default):
    """Nilai dari environment, lalu garda.env, lalu default."""
    value = os.environ.get(key)
    if value is None:
        value = _ENV.get(key)
    if value is None or str(value).strip() == "":
        return default
    return str(value).strip()


def ids_server_url():
    return f"http://{env('GARDA_IDS_HOST_IP', '10.200.0.1')}:{env('GARDA_PORT', '5000')}"


def expected_attacker_ip():
    return env("GARDA_ATTACKER_IP", "10.200.0.2")


def default_target():
    """Korban bawaan: ESP32 di testbed."""
    return env("GARDA_ESP32_IP", "192.168.1.76")


def token_path():
    _here = os.path.dirname(os.path.abspath(__file__))
    return env("GARDA_IDS_TOKEN_PATH", os.path.join(_here, ".ids_test_token"))


def read_token(path=None):
    path = path or token_path()
    with open(path, "r", encoding="utf-8") as f:
        token = f.read().strip()
    if not token:
        raise RuntimeError("Token IDS kosong.")
    return token


# =========================================================
# 2. PENJAGA SASARAN (lab-only). Inti keamanan skrip serangan.
# =========================================================

class LabTargetError(ValueError):
    """Sasaran tidak lolos penjaga lab (publik atau di luar daftar)."""


def _as_networks(items):
    nets = []
    for item in items:
        item = (item or "").strip()
        if not item:
            continue
        nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def lab_allow_networks(extra_env="GARDA_LAB_TARGETS"):
    """Daftar jaringan lab yang diizinkan: GARDA_ESP32_IP + GARDA_LAB_TARGETS.

    Selalu memuat minimal ESP32 korban, jadi daftar tidak pernah kosong.
    """
    items = [default_target()]
    extra = env(extra_env, "")
    if extra:
        items += [x for x in extra.split(",") if x.strip()]
    return _as_networks(items)


def resolve_host(host, resolver=None):
    """Kembalikan daftar IP (string) untuk host. Literal IP dikembalikan apa
    adanya. resolver dapat diganti untuk pengujian."""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    resolver = resolver or (lambda h: socket.getaddrinfo(h, None))
    ips = set()
    try:
        for info in resolver(host):
            ips.add(info[4][0])
    except socket.gaierror as exc:
        raise LabTargetError(f"nama '{host}' tidak bisa di-resolve: {exc}") from exc
    if not ips:
        raise LabTargetError(f"nama '{host}' tidak menghasilkan IP")
    return sorted(ips)


def assert_lab_target(host, allow_networks=None, resolver=None):
    """Pastikan `host` adalah alamat testbed. Melempar LabTargetError bila:
      * IP publik/global (bukan privat/loopback/link-local), atau
      * tidak ada di allow_networks (bawaan: lab_allow_networks()).
    Mengembalikan daftar IP hasil resolusi bila lolos.
    """
    if allow_networks is None:
        allow_networks = lab_allow_networks()
    ips = resolve_host(host, resolver)
    for ip_str in ips:
        ip = ipaddress.ip_address(ip_str)
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            raise LabTargetError(
                f"sasaran {host} -> {ip_str} adalah alamat publik/global. "
                "Skrip ini HANYA untuk testbed tertutup milik sendiri; "
                "tidak akan menembak jaringan luar.")
        if allow_networks and not any(ip in net for net in allow_networks):
            allowed = ", ".join(str(n) for n in allow_networks)
            raise LabTargetError(
                f"sasaran {host} -> {ip_str} tidak ada di daftar lab ({allowed}). "
                "Tambahkan lewat GARDA_LAB_TARGETS di garda.env bila itu memang "
                "perangkat testbed Anda sendiri.")
    return ips


# =========================================================
# 3. KLIEN IDS: registrasi + label (sama perilakunya dgn dos_attack.py)
# =========================================================

class IdsClient:
    """Pembungkus tipis untuk /register-test-client dan /setlabel."""

    def __init__(self, server_url=None, token=None, expected_ip=None,
                 session=None, log=print, timeout=5):
        self.server_url = server_url or ids_server_url()
        self.token = token
        self.expected_ip = expected_ip or expected_attacker_ip()
        self.session = session or requests.Session()
        self.log = log
        self.timeout = timeout

    def _headers(self):
        return {"X-IDS-Test-Token": self.token}

    def register(self, quiet=False):
        """Daftarkan IP namespace ke IDS (bukti atribusi)."""
        try:
            response = self.session.post(
                f"{self.server_url}/register-test-client",
                headers=self._headers(), timeout=self.timeout)
            response.raise_for_status()
            data = response.json()
            if data.get("ok") is not True:
                raise RuntimeError("registrasi ditolak IDS")
            if data.get("attacker_ip") != self.expected_ip:
                raise RuntimeError(f"IP tidak sesuai: {data.get('attacker_ip')}")
            if not quiet:
                self.log(f"[REGISTRASI] BERHASIL | Attacker IP: {data['attacker_ip']} | "
                         f"TTL: {data.get('expires_in')} detik")
            return True
        except Exception as exc:  # noqa: BLE001 - laporkan apa pun, jangan berhenti diam
            self.log(f"[REGISTRASI] GAGAL | {type(exc).__name__}: {exc}")
            return False

    def set_label(self, label, run_id, scenario):
        """Catat label ground truth (dos/normal) untuk dataset. Hanya
        'normal' dan 'dos' yang diterima server; jenis serangan ada di
        `scenario`."""
        for attempt in range(3):
            try:
                response = self.session.post(
                    f"{self.server_url}/setlabel", headers=self._headers(),
                    json={"label": label, "run_id": run_id, "scenario": scenario},
                    timeout=self.timeout)
                if response.status_code == 200:
                    self.log(f"[LABEL] {label.upper()} (run {run_id})")
                    if label == "dos":
                        self.warn_if_blocked(response)
                    return True
                self.log(f"[LABEL] Ditolak ({response.status_code}): {response.text[:120]}")
                return False
            except requests.RequestException as exc:
                self.log(f"[LABEL] Percobaan {attempt + 1} gagal: {type(exc).__name__}")
        return False

    def warn_if_blocked(self, response):
        """Peringatkan bila IP penguji masih diblokir dari run sebelumnya.
        Saat merekam dataset IPS biasanya dimatikan (GARDA_IPS_ENABLED=false),
        jadi ini hanya info."""
        try:
            ips = (response.json() or {}).get("ips") or {}
        except ValueError:
            return
        strikes = ips.get("offender_strikes") or 0
        if ips.get("attacker_blocked") is True:
            self.log("[PERINGATAN] IP penguji MASIH DIBLOKIR dari run sebelumnya. "
                     "Trafik run ini akan dibuang firewall. Jalankan 'garda-reset-ips' "
                     "di Pi (atau matikan IPS) untuk run bersih.")
        elif strikes:
            self.log(f"[INFO] Riwayat pelanggaran IP penguji: {strikes}.")


# =========================================================
# 4. BANTU-BANTU RUN (run_id + ringkasan)
# =========================================================

def make_run_id():
    return datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def save_summary(summary, here=None, run_id=None):
    """Simpan ringkasan ke <here>/runs/<run_id>.json (sama lokasi dgn
    dos_attack.py sehingga garda-repeat-runs/-audit dapat membacanya)."""
    here = here or os.path.dirname(os.path.abspath(__file__))
    run_id = run_id or summary.get("run_id")
    runs_dir = os.path.join(here, "runs")
    os.makedirs(runs_dir, exist_ok=True)
    path = os.path.join(runs_dir, f"{run_id}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    return path
