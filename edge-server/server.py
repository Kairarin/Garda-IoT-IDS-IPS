
"""
Flask IDS Server v7.0 (RF + XGBOOST + IDS STATE MACHINE + RESOURCE MONITORING)
================================================================================
TAMBAHAN dari v6.1:
  [NEW] Import psutil untuk membaca resource Raspberry Pi (CPU%, Memory%)
  [NEW] Fungsi get_pi_resources() — dipanggil setiap update dashboard
  [NEW] Terima field baru dari ESP32: free_heap, heap_usage, cpu_load
  [NEW] Panel SYSTEM RESOURCE di dashboard (bawah IDS DETECTION STATS)
  [NEW] CSV tambahan kolom: esp32_heap_usage, esp32_cpu_load, pi_cpu, pi_memory
        (kolom lama tidak berubah urutan/namanya)

TIDAK DIUBAH:
  arsitektur, Flask routes, async CSV, queue, threading,
  Waitress, health endpoint, /status, /setlabel,
  ML inference workflow, rolling stats, model loading,
  ESP32 payload structure lama, state machine, semua logika IDS

[UPDATE] latency_ms -> rtt_ms (Round-Trip Time)
"""

from flask import Flask, request, jsonify, send_from_directory
import pandas as pd
import numpy as np
import os, time, queue, threading, csv, logging, atexit, json
import ipaddress
import math
import secrets
from datetime import datetime
from datetime import timezone
import sys
import hmac
import hashlib
_HERE = os.path.dirname(os.path.abspath(__file__))
# Modul observability dicari di folder server dulu, lalu di /opt/garda-iot.
sys.path.insert(0, "/opt/garda-iot")
sys.path.insert(0, _HERE)
from garda_observability import emit_event,  GardaObservability, read_events, read_telemetry, cases_snapshot, firewall_snapshot, health_snapshot, operator_audit_snapshot, summary_snapshot, save_manager_health_report
GARDA = GardaObservability()
# Durasi blokir bertingkat untuk pelaku berulang (tanpa dependensi luar).
from garda_offenders import OffenderLedger, parse_ladder, human_duration
from garda_gateway import GatewayMeter
from garda_seqguard import SeqGuard, ACCEPT as SEQ_ACCEPT
# Penjelasan alert (SHAP). Bila gagal dimuat, deteksi tetap berjalan tanpa XAI.
try:
    import garda_xai
except Exception as _xai_import_error:  # pragma: no cover - dicatat saat start
    garda_xai = None
    print(f"\033[93m[WARN] garda_xai tidak bisa dimuat ({_xai_import_error}); alert tanpa penjelasan XAI.\033[0m")
from collections import deque
import joblib
import warnings
import subprocess
from datetime import datetime

def write_ids_alert(final_status, src_ip, rtt_ms, cpu_load, device_id, case_id=None, xai_top=None):
    """Tulis alert kompatibel Wazuh dengan identitas insiden persisten.
    xai_top (opsional, hanya baris konfirmasi): fitur penyebab utama dari
    penjelasan SHAP, mis. 'packet_rate:86,rtt_ms:9' (didekode Wazuh)."""
    timestamp = datetime.now().astimezone().strftime('%Y-%m-%dT%H:%M:%S')
    log_line = (
        f"{timestamp} {final_status} "
        f"src_ip={src_ip} "
        f"rtt_ms={rtt_ms} "
        f"cpu_load={cpu_load} "
        f"device={device_id} "
        f"case_id={case_id or 'unknown'}"
        + (f" xai_top={xai_top}" if xai_top else "")
        + "\n"
    )
    try:
        with open("/var/log/ids_alerts.log", "a", encoding="utf-8") as f:
            f.write(log_line)
    except Exception as e:
        print(f"[LOG ERROR] {e}")

# ─── PSUTIL untuk resource Raspberry Pi ──────────────────
try:
    import psutil
    PSUTIL_READY = True
except ImportError:
    psutil = None
    PSUTIL_READY = False
    print("\033[93m[WARN] psutil tidak terinstall. Jalankan: pip install psutil\033[0m")

warnings.filterwarnings("ignore", category=UserWarning)

logging.getLogger("werkzeug").setLevel(logging.ERROR)
logging.getLogger("waitress").setLevel(logging.ERROR)

app = Flask(__name__)

# ─── CONFIG ──────────────────────────────────────────────
# Semua nilai bisa diubah lewat /etc/garda-iot/garda.env (KEY=VALUE) atau
# environment variable. Default di bawah sama dengan testbed yang berjalan,
# jadi server tetap jalan walaupun file konfigurasi belum ada.
GARDA_ENV_FILE = os.environ.get("GARDA_ENV_FILE", "/etc/garda-iot/garda.env")


def _load_env_file(path):
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                # Komentar di akhir baris ("60   # detik") seperti di
                # garda.env.example tidak ikut menjadi nilai.
                for sep in (" #", "\t#"):
                    if sep in value:
                        value = value.split(sep, 1)[0]
                values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


_GARDA_CFG = _load_env_file(GARDA_ENV_FILE)


def cfg(key, default):
    value = os.environ.get(key, _GARDA_CFG.get(key))
    if value is None or str(value).strip() == "":
        return default
    value = str(value).strip()
    if isinstance(default, bool):
        return value.lower() in ("1", "true", "yes", "on")
    if isinstance(default, int):
        return int(value)
    if isinstance(default, float):
        return float(value)
    return value


# Dataset v2 (firmware v7 + gerbang): skema CSV bertambah, jadi file bawaan baru
# supaya file v1 (dataset_realtime_log.csv) tidak tercampur.
CSV_FILE      = cfg("GARDA_CSV_FILE", "dataset_v2_realtime_log.csv")
PORT          = cfg("GARDA_PORT", 5000)

ESP32_IP      = cfg("GARDA_ESP32_IP", "192.168.1.76")
PI_IP         = cfg("GARDA_PI_IP", "192.168.1.19")
WAZUH_IP      = cfg("GARDA_WAZUH_IP", "192.168.1.78")

# Token klien uji (dipakai skrip serangan untuk registrasi dan label).
IDS_TEST_TOKEN_PATH = cfg(
    "GARDA_IDS_TOKEN_PATH",
    cfg("GARDA_TEST_TOKEN_FILE", os.path.join(_HERE, ".ids_test_token")),
)
# Token operator (dipakai Telegram controller untuk IGNORE). Terpisah dari
# token uji supaya skrip serangan tidak bisa mematikan IPS.
OPERATOR_TOKEN_PATH = cfg(
    "GARDA_OPERATOR_TOKEN_FILE", "/etc/garda-iot/operator.token"
)
IDS_TEST_TTL_SECONDS = cfg("GARDA_TEST_TTL_SECONDS", 180.0)
IDS_TEST_ALLOWED_SOURCES = frozenset(
    x.strip() for x in cfg("GARDA_TEST_ALLOWED_SOURCES", "10.200.0.2").split(",") if x.strip()
)
IDS_TEST_PROTECTED_IPS = frozenset({ESP32_IP, PI_IP, WAZUH_IP})

# Sumber /data yang diterima. Kosong = semua (perilaku lama).
DATA_ALLOWED_IPS = frozenset(
    x.strip() for x in cfg("GARDA_DATA_ALLOWED_IPS", "").split(",") if x.strip()
)
# Kunci HMAC telemetri ESP32. Kosong = tidak diperiksa (firmware lama).
# Disarankan disimpan di file (root:zidan 640), bukan di garda.env yang 644.
TELEMETRY_HMAC_KEY = cfg("GARDA_TELEMETRY_KEY", "")
TELEMETRY_KEY_FILE = cfg("GARDA_TELEMETRY_KEY_FILE", "/etc/garda-iot/telemetry.key")
if not TELEMETRY_HMAC_KEY and TELEMETRY_KEY_FILE:
    try:
        with open(TELEMETRY_KEY_FILE, encoding="utf-8") as _kf:
            TELEMETRY_HMAC_KEY = _kf.read().strip()
    except OSError:
        pass
# Fitur 4 (anti-replay): firmware v7 mengirim boot + seq. 1 = tolak sampel tanpa seq.
TELEMETRY_REQUIRE_SEQ = cfg("GARDA_TELEMETRY_REQUIRE_SEQ", False)
SEQ_GUARD = SeqGuard(cfg("GARDA_SEQ_STATE_FILE", "telemetry_seq_state.json"),
                     require_seq=TELEMETRY_REQUIRE_SEQ)
_auth_stats = {"bad_signature": 0, "accepted": 0}
_auth_event_at = {}

# Dataset v2: akuntansi lalu lintas di gerbang (table inet garda_gw, hanya counter).
GATEWAY = GatewayMeter(enabled=cfg("GARDA_GATEWAY_METER", True),
                       interval=cfg("GARDA_GATEWAY_INTERVAL", 1.0)).start()

# Penanda sesi rekaman (garda-session): skenario normal, uji, dll.
SESSION_FILE = cfg("GARDA_SESSION_FILE", "/var/lib/garda-iot/session.json")
_session_cache = {"mtime": None, "tag": None}


def current_session_tag():
    """Tag sesi rekaman aktif dari SESSION_FILE (dibaca ulang hanya bila berubah)."""
    try:
        mtime = os.path.getmtime(SESSION_FILE)
    except OSError:
        _session_cache.update(mtime=None, tag=None)
        return None
    if mtime != _session_cache["mtime"]:
        tag = None
        try:
            with open(SESSION_FILE, encoding="utf-8") as f:
                tag = (json.load(f) or {}).get("tag")
        except Exception:
            tag = None
        _session_cache.update(mtime=mtime, tag=(str(tag)[:64] if tag else None))
    return _session_cache["tag"]


def _auth_event(name, **fields):
    """Event keamanan telemetri, paling banyak satu per menit per jenis."""
    now = time.monotonic()
    if now - _auth_event_at.get(name, -1e9) < 60:
        return
    _auth_event_at[name] = now
    try:
        emit_event(name, None, target_ip=ESP32_IP, **fields)
    except Exception:
        logging.exception("[AUTH] gagal mencatat %s", name)
ids_test_state_lock = threading.Lock()
ids_test_source_ip = None
ids_test_registered_at = 0.0
QUEUE_MAXSIZE = 1000
_ROLLING_N    = 200

current_label = os.environ.get("LABEL_MODE", "normal")
current_run_id = None      # diisi oleh /setlabel (dos_attack.py) untuk ground truth
current_scenario = None

CSV_COLUMNS = [
    # ── Kolom lama (urutan tidak berubah) ─────────────
    "timestamp_unix", "timestamp_esp", "device_id",
    "interval_ms", "rtt_ms", "jitter_ms", "packet_rate",
    "label_aktual", "prediksi_rf", "prediksi_xgb",
    "temporary_status", "final_status",
    "attack_counter", "recovery_counter",
    # ── Kolom baru resource monitoring (ditambahkan di akhir) ──
    "esp32_heap_usage",   # heap usage ESP32 dalam persen (%)
    "esp32_cpu_load",     # estimasi CPU load ESP32 dalam persen (%)
    "pi_cpu",             # CPU usage Raspberry Pi dalam persen (%)
    "pi_memory",          # Memory usage Raspberry Pi dalam persen (%)
    # ── Network Quality (baru v8) — di bagian akhir ──
    "http_success_rate",
    "communication_loss",
    "timeout_rate",
    "network_health",
    # ── Dataset v2 (firmware v7 + gerbang Pi) — di bagian akhir ──
    "fw_version", "boot_id", "seq", "seq_gap", "probe_ok", "sig_ok",
    "gw_ok", "gw_pps", "gw_kbps", "gw_syn_ps", "gw_newconn_ps", "gw_resp_pps",
    "gw_rst_ps", "gw_flows", "gw_srcs", "gw_top_src", "gw_top_src_pps",
    "block_active", "ips_enabled", "run_id", "scenario", "session",
]

FEATURE_COLS = ["interval_ms", "rtt_ms", "jitter_ms", "packet_rate"]

# ─── ANSI ────────────────────────────────────────────────
R   = "\033[0m"
BO  = "\033[1m"
GR  = "\033[92m"
YE  = "\033[93m"
RE  = "\033[91m"
CY  = "\033[96m"
BL  = "\033[94m"
MA  = "\033[95m"
WHI = "\033[97m"

# ─── RESOURCE MONITORING STATE ───────────────────────────
_resource_lock    = threading.Lock()
_last_resource    = {
    "esp32_heap_usage" : 0.0,
    "esp32_cpu_load"   : 0.0,
    "pi_cpu"           : 0.0,
    "pi_memory"        : 0.0,
}

def get_pi_resources():
    """Baca CPU dan Memory Raspberry Pi via psutil secara non-blocking."""
    if not PSUTIL_READY:
        return 0.0, 0.0
    try:
        cpu_pct = psutil.cpu_percent(interval=None)
        mem     = psutil.virtual_memory()
        mem_pct = mem.percent
        return round(cpu_pct, 1), round(mem_pct, 1)
    except Exception:
        return 0.0, 0.0

if PSUTIL_READY:
    psutil.cpu_percent(interval=0.1)

# ─── LOAD MODEL ──────────────────────────────────────────
# Model dicari di GARDA_MODEL_DIR, lalu folder kerja (cara lama), lalu ./models.
MODEL_DIR = cfg("GARDA_MODEL_DIR", "")
if not MODEL_DIR:
    MODEL_DIR = next(
        (d for d in (os.getcwd(), _HERE, os.path.join(_HERE, "models"))
         if os.path.exists(os.path.join(d, "model_rf.pkl"))),
        os.getcwd(),
    )
print(f"\n{CY}{'='*60}{R}")
print(f"{BO}  MEMUAT MODEL MACHINE LEARNING...{R}")
print(f"{CY}{'='*60}{R}")
try:
    model_rf  = joblib.load(os.path.join(MODEL_DIR, "model_rf.pkl"))
    model_xgb = joblib.load(os.path.join(MODEL_DIR, "model_xgb.pkl"))
    encoder   = joblib.load(os.path.join(MODEL_DIR, "label_encoder.pkl"))
    ML_READY  = True
    print(f"  {GR}✅ Random Forest : Siap!{R}")
    print(f"  {GR}✅ XGBoost       : Siap!{R}")
    print(f"  {GR}✅ Label Encoder : Siap!{R}")
except Exception as e:
    model_rf = model_xgb = encoder = None
    ML_READY = False
    print(f"  {RE}❌ Gagal memuat model: {e}{R}")
    print(f"  {YE}   Pastikan model_rf.pkl, model_xgb.pkl, label_encoder.pkl ada.{R}")

# ─── EXPLAINABLE ALERT (SHAP RF + XGB) ───────────────────
# GARDA_XAI_ENABLED=0 mematikan penjelasan (deteksi tidak berubah).
XAI_ENABLED = cfg("GARDA_XAI_ENABLED", True)
XAI_BASELINE_SAMPLES = cfg("GARDA_XAI_BASELINE_SAMPLES", 600)
XAI_EXPLAINER = None
if ML_READY and XAI_ENABLED and garda_xai is not None:
    try:
        _xai_t0 = time.perf_counter()
        XAI_EXPLAINER = garda_xai.EnsembleExplainer(model_rf, model_xgb, encoder, FEATURE_COLS)
        print(f"  {GR}✅ XAI (SHAP)    : Siap! ({(time.perf_counter() - _xai_t0) * 1000:.0f} ms){R}")
    except Exception as e:
        XAI_EXPLAINER = None
        print(f"  {YE}⚠️  XAI (SHAP) nonaktif: {e}{R}")
print(f"{CY}{'='*60}{R}\n")

# ─── IN-MEMORY COUNTERS ───────────────────────────────────
_counters      = {"total": 0, "normal": 0, "dos": 0}
_counters_lock = threading.Lock()

_display_counters = {"total": 0, "normal": 0, "dos": 0}
_display_lock     = threading.Lock()

_rolling = {
    "normal": {k: deque(maxlen=_ROLLING_N) for k in FEATURE_COLS},
    "dos"   : {k: deque(maxlen=_ROLLING_N) for k in FEATURE_COLS},
}
_rolling_lock = threading.Lock()

# ─── ASYNC CSV WRITER ────────────────────────────────────
write_queue = queue.Queue(maxsize=QUEUE_MAXSIZE)

def csv_writer_thread():
    while True:
        try:
            row = write_queue.get(timeout=2)
        except queue.Empty:
            continue

        try:
            if row is None:
                return

            file_exists = os.path.exists(CSV_FILE)

            if file_exists and os.path.getsize(CSV_FILE) > 0:
                with open(CSV_FILE, "r", newline="", encoding="utf-8") as f:
                    existing_header = next(csv.reader(f), None)

                if existing_header != CSV_COLUMNS:
                    raise ValueError(
                        f"CSV header mismatch: expected {len(CSV_COLUMNS)} "
                        f"columns, found {len(existing_header or [])}. "
                        "Writing stopped to protect existing data."
                    )

            with open(CSV_FILE, "a", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
                if not file_exists or os.path.getsize(CSV_FILE) == 0:
                    writer.writeheader()
                writer.writerow(row)

        except Exception:
            logging.exception("[CSV WRITER ERROR] Gagal menulis dataset")

        finally:
            write_queue.task_done()

csv_thread = threading.Thread(
    target=csv_writer_thread,
    name="csv-writer",
    daemon=True
)
csv_thread.start()

def shutdown_csv_writer():
    logging.info("[CSV WRITER] Menunggu antrean selesai...")
    write_queue.put(None)
    write_queue.join()
    csv_thread.join(timeout=10)

    if csv_thread.is_alive():
        logging.error("[CSV WRITER] Thread belum berhenti setelah timeout")
    else:
        logging.info("[CSV WRITER] Shutdown selesai")

atexit.register(shutdown_csv_writer)

# ═══════════════════════════════════════════════════════════
#  IDS STATE MACHINE — GLOBAL VARIABLES
# ═══════════════════════════════════════════════════════════
IDS_STATE            = "NORMAL"
IDS_ATTACK_COUNTER   = 0
IDS_RECOVERY_COUNTER = 0
IDS_CONFIRM_SHOWN    = False

ATTACK_CONFIRM_THRESHOLD  = cfg("GARDA_CONFIRM_K", 10)
RECOVERY_NORMAL_THRESHOLD = cfg("GARDA_RECOVERY_R", 5)

# "consecutive" = K sampel DOS berturut-turut (perilaku asli, default).
# "kofn"        = K dari N sampel terakhir (tahan terhadap serangan putus-sambung).
IDS_CONFIRM_MODE = cfg("GARDA_CONFIRM_MODE", "consecutive").lower()
IDS_WINDOW_N     = cfg("GARDA_CONFIRM_N", 12)
_ids_window      = deque(maxlen=max(1, IDS_WINDOW_N))

ids_lock = threading.Lock()

# ─── XAI: jendela sampel terakhir + baseline normal bergulir ─────
# Jendela menyimpan (fitur, status sementara) sampel terakhir sebanyak
# jendela konfirmasi. Penjelasan dihitung SEKALI per insiden (saat DoS
# dikonfirmasi atau konfirmasi ditahan gerbang), bukan per sampel.
_xai_lock = threading.Lock()
_xai_window = deque(maxlen=max(1, ATTACK_CONFIRM_THRESHOLD, IDS_WINDOW_N))
XAI_BASELINE = (
    garda_xai.RollingBaseline(FEATURE_COLS, maxlen=max(30, XAI_BASELINE_SAMPLES))
    if XAI_EXPLAINER is not None else None
)


def xai_observe_sample(features, temp_status):
    if XAI_EXPLAINER is None:
        return
    with _xai_lock:
        _xai_window.append((tuple(float(v) for v in features), temp_status))


def xai_note_normal(features):
    """Sampel yang dinilai NORMAL oleh kedua model DAN state machine."""
    if XAI_BASELINE is not None:
        XAI_BASELINE.add(features)


def xai_explain_window():
    """Field penjelasan untuk event (selalu dict, tidak pernah raise).
    Dijelaskan: sampel DOS INDICATED dalam jendela (bila ada), selain itu
    seluruh jendela."""
    if XAI_EXPLAINER is None:
        return {"xai_reason": "unavailable", "xai_status": "disabled"}
    try:
        with _xai_lock:
            rows = list(_xai_window)
        use = [f for f, st in rows if st == "DOS INDICATED"] or [f for f, _ in rows]
        if not use:
            return {"xai_reason": "unavailable", "xai_status": "no_samples"}
        baseline, source = XAI_BASELINE.get() if XAI_BASELINE is not None else ({}, "none")
        out = XAI_EXPLAINER.explain(
            pd.DataFrame(use, columns=FEATURE_COLS), baseline, source, window=len(rows)
        )
        out["xai_status"] = "ok"
        x = out.get("xai", {})
        print(f"{MA}[XAI] {out.get('xai_reason')} | P(DoS) RF {x.get('p_dos_rf')} "
              f"XGB {x.get('p_dos_xgb')} | {len(use)} sampel | {x.get('compute_ms')} ms{R}")
        return out
    except Exception as exc:
        logging.exception("[XAI] Gagal menghitung penjelasan")
        return {"xai_reason": "unavailable", "xai_status": f"error:{type(exc).__name__}"}


class _XaiOnce:
    """Hitung penjelasan paling banyak sekali per request (lazy)."""

    def __init__(self):
        self.value = None

    def __call__(self):
        if self.value is None:
            self.value = xai_explain_window()
        return self.value

# ─── IPS FIREWALL CONFIGURATION ──────────────────────────
IPS_ENABLED = cfg("GARDA_IPS_ENABLED", True)

IPS_NFT_TABLE = cfg("GARDA_NFT_TABLE", "ids_ips_auto")
IPS_NFT_SET = cfg("GARDA_NFT_SET", "blocked_attackers")
# Set "cooldown_guard" sekarang berfungsi sebagai memori "pelaku berulang":
# IP yang pernah diblokir dan menyerang lagi langsung diblokir ulang.
IPS_RECENT_SET = "cooldown_guard"

IPS_ATTACKER_IP = cfg("GARDA_ATTACKER_IP", "10.200.0.2")
IPS_PROTECTED_IP = ESP32_IP

IPS_BLOCK_SECONDS = cfg("GARDA_BLOCK_SECONDS", 60)
IPS_COOLDOWN_SECONDS = cfg("GARDA_REPEAT_MEMORY_SECONDS", 300)
# Selama serangan masih terdeteksi, blokir diperpanjang setiap N detik.
IPS_REFRESH_SECONDS = cfg("GARDA_BLOCK_REFRESH_SECONDS", 10)
# Pelaku berulang diblokir setelah sampel serangan ke-N (bukan 20).
IPS_REPEAT_THRESHOLD = cfg("GARDA_REPEAT_THRESHOLD", 1)
ips_last_refresh = 0.0

# Durasi blokir bertingkat (pelaku berulang). Setiap blokir BARU untuk IP
# yang sama dalam GARDA_OFFENDER_WINDOW_SECONDS naik satu anak tangga.
# GARDA_BLOCK_LADDER=60 (satu anak tangga) = perilaku lama (ablation).
IPS_BLOCK_LADDER = parse_ladder(
    cfg("GARDA_BLOCK_LADDER", ""),
    fallback=(IPS_BLOCK_SECONDS, max(600, IPS_BLOCK_SECONDS), max(3600, IPS_BLOCK_SECONDS)),
)
IPS_OFFENDER_WINDOW_SECONDS = cfg("GARDA_OFFENDER_WINDOW_SECONDS", 86400)
IPS_OFFENDER_FILE = cfg("GARDA_OFFENDER_FILE", "/var/lib/garda-iot/offenders.json")
OFFENDERS = OffenderLedger(IPS_OFFENDER_FILE, IPS_BLOCK_LADDER, IPS_OFFENDER_WINDOW_SECONDS)

ips_lock = threading.Lock()
ips_block_active = False
ips_cooldown_until = 0.0
ips_last_action = "IDLE"
# Blokir yang sedang/terakhir berjalan: nomor pelanggaran dan durasinya.
ips_current_strike, ips_current_block_seconds = OFFENDERS.current_block(IPS_ATTACKER_IP)

# Counter IPS terpisah dari counter IDS.
IPS_ATTACK_THRESHOLD = cfg("GARDA_IPS_THRESHOLD", 20)
IPS_ATTACK_COUNTER = 0
IPS_BLOCK_TRIGGERED = False
IPS_IGNORE_ACTIVE = False
IPS_IGNORE_CASE_ID = None
ips_counter_lock = threading.Lock()


def ips_get_set_status(set_name):
    """Periksa keberadaan IP penyerang dalam nftables set."""
    try:
        result = subprocess.run(
            [
                "/usr/bin/sudo", "-n", "/usr/sbin/nft",
                "get", "element", "inet", IPS_NFT_TABLE,
                set_name, "{", IPS_ATTACKER_IP, "}"
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False
        )

        if result.returncode == 0:
            return True

        error = result.stderr.lower()

        if (
            "could not process rule: no such file or directory" in error
            or "element does not exist" in error
            or "element not found" in error
        ):
            return False

        logging.error(
            "[IPS] Gagal memeriksa set %s: %s",
            set_name, result.stderr.strip()
        )
        return None

    except Exception:
        logging.exception("[IPS] Exception saat memeriksa nftables")
        return None


def ips_get_block_status():
    """Periksa apakah IP penyerang sedang diblokir."""
    return ips_get_set_status(IPS_NFT_SET)


# Cache singkat untuk jalur telemetri. Setiap "sudo nft" menghasilkan 3 alert
# Wazuh (PAM session opened/closed + sudo), dan telemetri datang ~2x per
# detik. Aksi block/unblock/IGNORE tetap memanggil nft langsung.
_SET_STATUS_TTL = 2.0
_set_status_cache = {}
_set_status_cache_lock = threading.Lock()


def ips_get_set_status_cached(set_name):
    now = time.monotonic()
    with _set_status_cache_lock:
        hit = _set_status_cache.get(set_name)
        if hit is not None and now - hit[0] < _SET_STATUS_TTL:
            return hit[1]
    value = ips_get_set_status(set_name)
    with _set_status_cache_lock:
        if value is None:
            _set_status_cache.pop(set_name, None)
        else:
            _set_status_cache[set_name] = (time.monotonic(), value)
    return value


def ips_invalidate_set_cache():
    with _set_status_cache_lock:
        _set_status_cache.clear()


def _nft_batch(commands):
    """Jalankan beberapa perintah nft sebagai satu transaksi atomik."""
    result = subprocess.run(
        ["/usr/bin/sudo", "-n", "/usr/sbin/nft", "-f", "-"],
        input="\n".join(commands) + "\n",
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    ips_invalidate_set_cache()
    return result


def _block_commands(src_ip, block_seconds=None):
    """
    Pasang (atau perpanjang) blokir secara atomik.
    'add' dulu supaya elemen pasti ada, lalu 'delete' + 'add' untuk mengatur
    ulang timeout. Karena satu transaksi, tidak ada jeda tanpa blokir.
    """
    t = f"inet {IPS_NFT_TABLE}"
    seconds = int(block_seconds or IPS_BLOCK_SECONDS)
    memory = seconds + IPS_COOLDOWN_SECONDS
    return [
        f"add element {t} {IPS_NFT_SET} {{ {src_ip} timeout {seconds}s }}",
        f"delete element {t} {IPS_NFT_SET} {{ {src_ip} }}",
        f"add element {t} {IPS_NFT_SET} {{ {src_ip} timeout {seconds}s }}",
        f"add element {t} {IPS_RECENT_SET} {{ {src_ip} timeout {memory}s }}",
        f"delete element {t} {IPS_RECENT_SET} {{ {src_ip} }}",
        f"add element {t} {IPS_RECENT_SET} {{ {src_ip} timeout {memory}s }}",
    ]


def ips_activate_block(src_ip, refresh=False):
    """
    Blokir penyerang. Durasi mengikuti tangga pelaku berulang
    (IPS_BLOCK_LADDER): blokir baru ke-n dalam jendela catatan memakai anak
    tangga ke-n. Dipanggil ulang (refresh) setiap IPS_REFRESH_SECONDS selama
    serangan masih berjalan dengan durasi yang sama, sehingga blokir tidak
    lepas di tengah serangan (perbaikan celah F5). Perpanjangan dan blokir
    yang masih aktif tidak dihitung sebagai pelanggaran baru.
    """
    global ips_last_action, ips_last_refresh
    global ips_current_strike, ips_current_block_seconds

    if not IPS_ENABLED or src_ip != IPS_ATTACKER_IP:
        return False

    with ips_lock:
        # Cek ulang di dalam lock agar IGNORE tidak kalah race
        # dengan proses auto-block yang sedang berjalan.
        with ips_counter_lock:
            if IPS_IGNORE_ACTIVE:
                ips_last_action = "IGNORED"
                return False

        new_strike = False
        if refresh and ips_current_strike > 0:
            strike, seconds = ips_current_strike, ips_current_block_seconds
        elif refresh:
            strike, seconds = OFFENDERS.current_block(src_ip)
        elif ips_get_block_status() is True:
            # Blokir sebelumnya masih aktif (mis. case baru saat blokir belum
            # habis): kelanjutan insiden yang sama, bukan pelanggaran baru.
            strike, seconds = OFFENDERS.current_block(src_ip)
            refresh = True
        else:
            strike, seconds = OFFENDERS.next_block(src_ip)
            new_strike = True

        try:
            result = _nft_batch(_block_commands(src_ip, seconds))
        except Exception:
            ips_last_action = "ERROR_EXCEPTION"
            logging.exception("[IPS] Exception saat mengaktifkan blokir")
            return False

        if result.returncode != 0:
            ips_last_action = "ERROR_BLOCK"
            logging.error("[IPS] Gagal mengaktifkan blokir: %s", result.stderr.strip())
            return False

        if new_strike:
            strike = OFFENDERS.record_block(src_ip, seconds)
        ips_current_strike, ips_current_block_seconds = strike, int(seconds)
        ips_last_refresh = time.monotonic()
        if refresh:
            ips_last_action = "BLOCK_REFRESHED"
        else:
            ips_last_action = "BLOCKED"
            logging.warning(
                "[IPS] IP %s diblokir menuju %s selama %s detik (pelanggaran ke-%s "
                "dalam %s jam; diperpanjang selama serangan berlanjut).",
                src_ip, IPS_PROTECTED_IP, seconds, strike,
                round(IPS_OFFENDER_WINDOW_SECONDS / 3600, 1),
            )
        return True


def ips_block_info():
    """Info tangga blokir untuk event, status, dan dashboard."""
    with ips_lock:
        strike, seconds = ips_current_strike, ips_current_block_seconds
    _, next_seconds = OFFENDERS.next_block(IPS_ATTACKER_IP)
    return {
        "offender_strike": int(strike),
        "block_seconds": int(seconds),
        "next_block_seconds": int(next_seconds),
        "block_ladder": OFFENDERS.ladder_text(),
        "offender_window_hours": round(IPS_OFFENDER_WINDOW_SECONDS / 3600, 2),
    }


def ips_process_state(final_st, src_ip):
    """
    - NORMAL mereset counter dan siklus pemblokiran (blokir aktif tetap
      berjalan sampai timeout-nya habis).
    - Sampel serangan menambah counter IPS. Blokir dipasang saat counter
      mencapai IPS_ATTACK_THRESHOLD, atau IPS_REPEAT_THRESHOLD untuk IP yang
      baru saja diblokir (serangan putus-sambung).
    - Selama serangan berlanjut, blokir diperpanjang.
    """
    global IPS_ATTACK_COUNTER, IPS_BLOCK_TRIGGERED
    global IPS_IGNORE_ACTIVE, IPS_IGNORE_CASE_ID, ips_last_action

    should_block = False
    should_refresh = False

    with ips_counter_lock:
        if final_st == "NORMAL":
            if IPS_ATTACK_COUNTER != 0 or IPS_BLOCK_TRIGGERED or IPS_IGNORE_ACTIVE:
                logging.info(
                    "[IPS] Siklus selesai. Counter direset dari %s ke 0.",
                    IPS_ATTACK_COUNTER
                )
            IPS_ATTACK_COUNTER = 0
            IPS_BLOCK_TRIGGERED = False
            IPS_IGNORE_ACTIVE = False
            IPS_IGNORE_CASE_ID = None
            if ips_last_action.startswith("IGNORED"):
                ips_last_action = "IDLE"
            return

        if final_st not in ("DOS ATTACK IN PROGRESS", "CONFIRMED DOS ATTACK"):
            return

        if IPS_ATTACK_COUNTER < IPS_ATTACK_THRESHOLD:
            IPS_ATTACK_COUNTER += 1

        # IDS tetap menghitung dan mendeteksi serangan.
        # Namun IPS tidak melakukan auto-block selama IGNORE aktif.
        if IPS_IGNORE_ACTIVE:
            IPS_BLOCK_TRIGGERED = True
            return

        if not IPS_ENABLED or src_ip != IPS_ATTACKER_IP:
            return

        if IPS_BLOCK_TRIGGERED:
            should_refresh = (
                ips_last_action in ("BLOCKED", "BLOCK_REFRESHED")
                and time.monotonic() - ips_last_refresh >= IPS_REFRESH_SECONDS
            )
        else:
            threshold = IPS_ATTACK_THRESHOLD
            if IPS_ATTACK_COUNTER < threshold:
                # Pelaku berulang: cukup IPS_REPEAT_THRESHOLD sampel.
                if ips_get_set_status(IPS_RECENT_SET):
                    threshold = min(threshold, max(1, IPS_REPEAT_THRESHOLD))
            if IPS_ATTACK_COUNTER >= threshold:
                IPS_BLOCK_TRIGGERED = True
                should_block = True

    if should_refresh:
        ips_activate_block(src_ip, refresh=True)
        return

    if should_block:
        logging.warning(
            "[IPS] Threshold tercapai (%s sampel). Memulai Auto Block untuk %s.",
            IPS_ATTACK_COUNTER, src_ip
        )
        block_result = ips_activate_block(src_ip)
        with ips_lock:
            action = ips_last_action
        if not block_result and action not in ("BLOCKED", "IGNORED", "IGNORED_UNBLOCKED"):
            with ips_counter_lock:
                IPS_BLOCK_TRIGGERED = False
            logging.error(
                "[IPS] Auto Block gagal (%s). "
                "Percobaan ulang diizinkan pada data serangan berikutnya.",
                action
            )


# ─── IPS WATCHDOG (bukti dari sisi jaringan) ─────────────
# Membaca counter nftables setiap beberapa detik:
#  - "garda_observe": paket dari namespace penguji menuju ESP32 (atribusi IP
#    berdasarkan lalu lintas nyata, bukan hanya registrasi token).
#  - "garda_drop": paket yang dibuang karena IP sedang diblokir. Kalau masih
#    naik, penyerang masih menyerang, jadi blokir diperpanjang walaupun
#    telemetri ESP32 sudah kembali normal (perbaikan celah blokir lepas).
IPS_WATCHDOG_SECONDS = cfg("GARDA_WATCHDOG_SECONDS", 2.0)
IPS_MAX_BLOCK_SECONDS = cfg("GARDA_MAX_BLOCK_SECONDS", 3600)
FLOW_MIN_PPS = cfg("GARDA_FLOW_MIN_PPS", 5.0)
FLOW_FRESH_SECONDS = cfg("GARDA_FLOW_FRESH_SECONDS", 10.0)
# Watchdog baru memperpanjang blokir bila paket yang dibuang >= FLOW_MIN_PPS pada
# N sampel watchdog BERTURUT-TURUT (bawaan 2, sekitar 4 detik). Serangan nyata
# membuang paket terus-menerus, sedangkan lonjakan sesaat setelah serangan
# berhenti (retransmisi TCP dari koneksi yang masih terbuka saat blokir
# dipasang; pada run 22-12-2026 muncul di umur blokir +-79 dan +-159 detik)
# hanya terlihat di satu sampel, jadi tidak lagi memperpanjang blokir.
# GARDA_BLOCK_EXTEND_SAMPLES=1 mengembalikan perilaku lama (eksperimen ablation).
IPS_EXTEND_SAMPLES = max(1, int(cfg("GARDA_BLOCK_EXTEND_SAMPLES", 2)))
_extend_stats = {"ignored_bursts": 0}

_flow_lock = threading.Lock()
_flow = {
    "observe_pps": 0.0,      # paket/detik penguji -> ESP32 (termasuk yang dibuang)
    "drop_pps": 0.0,         # paket/detik yang dibuang IPS
    "last_active_at": 0.0,   # monotonic terakhir lalu lintas >= FLOW_MIN_PPS
    "available": False,      # counter terbaca?
}


def _nft_rule_counters():
    """Kembalikan {comment: packets} dari chain forward IPS, atau None."""
    try:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", "/usr/sbin/nft", "-j", "list", "chain",
             "inet", IPS_NFT_TABLE, "forward"],
            capture_output=True, text=True, timeout=3, check=False,
        )
        if result.returncode != 0:
            return None
        data = json.loads(result.stdout)
    except Exception:
        return None
    counters = {}
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        packets = None
        verdict_drop = False
        for expr in rule.get("expr", []):
            if "counter" in expr and isinstance(expr["counter"], dict):
                packets = int(expr["counter"].get("packets", 0))
            if "drop" in expr:
                verdict_drop = True
        if packets is None:
            continue
        name = rule.get("comment") or ("garda_drop" if verdict_drop else "garda_observe")
        counters[name] = counters.get(name, 0) + packets
    return counters


def flow_attribution():
    """IP penguji jika lalu lintasnya ke ESP32 terlihat baru-baru ini."""
    with _flow_lock:
        fresh = (
            _flow["available"]
            and _flow["last_active_at"] > 0
            and time.monotonic() - _flow["last_active_at"] <= FLOW_FRESH_SECONDS
        )
        return (IPS_ATTACKER_IP if fresh else None), dict(_flow)


def ips_watchdog_loop():
    global ips_last_action
    prev = None
    prev_t = None
    block_started = None
    last_extend_event = 0.0
    drop_streak = 0          # sampel berturut-turut dengan paket dibuang >= FLOW_MIN_PPS
    while True:
        time.sleep(max(0.5, IPS_WATCHDOG_SECONDS))
        counters = _nft_rule_counters()
        now = time.monotonic()
        if counters is None:
            with _flow_lock:
                _flow["available"] = False
            prev = None
            drop_streak = 0
            continue

        observe = counters.get("garda_observe", 0)
        drop = counters.get("garda_drop", 0)
        if prev is None or prev_t is None:
            prev, prev_t = (observe, drop), now
            continue
        dt = max(0.001, now - prev_t)
        # Counter bisa reset kalau table dimuat ulang.
        d_obs = observe - prev[0] if observe >= prev[0] else observe
        d_drop = drop - prev[1] if drop >= prev[1] else drop
        prev, prev_t = (observe, drop), now

        obs_pps = d_obs / dt
        drop_pps = d_drop / dt
        prev_streak = drop_streak
        drop_streak = drop_streak + 1 if drop_pps >= FLOW_MIN_PPS else 0
        with _flow_lock:
            _flow["available"] = True
            _flow["observe_pps"] = round(obs_pps, 2)
            _flow["drop_pps"] = round(drop_pps, 2)
            if obs_pps >= FLOW_MIN_PPS:
                _flow["last_active_at"] = now

        if not IPS_ENABLED:
            continue
        with ips_counter_lock:
            ignore_active = IPS_IGNORE_ACTIVE
        with ips_lock:
            action = ips_last_action

        if action not in ("BLOCKED", "BLOCK_REFRESHED"):
            block_started = None
            drop_streak = 0
            continue
        if block_started is None:
            block_started = now

        if ips_get_block_status() is False:
            # Timeout nftables habis: perbarui status supaya dashboard akurat.
            with ips_lock:
                if ips_last_action in ("BLOCKED", "BLOCK_REFRESHED"):
                    ips_last_action = "BLOCK_EXPIRED"
            block_started = None
            continue

        if drop_streak == 0 and 0 < prev_streak < IPS_EXTEND_SAMPLES:
            # Lonjakan sesaat (kurang dari N sampel) saat blokir aktif: diabaikan.
            _extend_stats["ignored_bursts"] += 1
            logging.info(
                "[IPS] Lonjakan paket dibuang %s sampel (< %s) diabaikan; blokir tidak diperpanjang.",
                prev_streak, IPS_EXTEND_SAMPLES)
        if ignore_active or drop_streak < IPS_EXTEND_SAMPLES:
            continue
        if now - block_started >= IPS_MAX_BLOCK_SECONDS:
            continue
        if now - ips_last_refresh < IPS_REFRESH_SECONDS:
            continue
        if ips_activate_block(IPS_ATTACKER_IP, refresh=True):
            if now - last_extend_event >= 30:
                last_extend_event = now
                try:
                    info = ips_block_info()
                    emit_event(
                        "BLOCK_EXTENDED", GARDA.block_case_id(),
                        src_ip=IPS_ATTACKER_IP, target_ip=IPS_PROTECTED_IP,
                        reason="attacker_still_sending_while_blocked",
                        dropped_pps=round(drop_pps, 2),
                        consecutive_samples=int(drop_streak),
                        block_age_seconds=round(now - block_started, 1),
                        new_timeout_seconds=info["block_seconds"],
                        offender_strike=info["offender_strike"],
                    )
                except Exception:
                    logging.exception("[IPS] Gagal mencatat BLOCK_EXTENDED")


if IPS_ENABLED:
    threading.Thread(target=ips_watchdog_loop, name="ips-watchdog", daemon=True).start()


# ─── HELPER ML ───────────────────────────────────────────
def normalize_label(x):
    if x is None:
        return "unknown"
    if isinstance(x, (np.integer, np.int64, int)):
        try:
            return str(encoder.inverse_transform([int(x)])[0]).strip().lower()
        except Exception:
            return str(x)
    return str(x).strip().lower()

def predict_rf(X_df):
    return normalize_label(model_rf.predict(X_df)[0])

def predict_xgb(X_df):
    return normalize_label(model_xgb.predict(X_df)[0])

# ─── TEMPORARY STATUS ────────────────────────────────────
def get_temporary_status(rf_label, xgb_label):
    if rf_label == "normal" and xgb_label == "normal":
        return "NORMAL"
    elif rf_label == "dos" and xgb_label == "dos":
        return "DOS INDICATED"
    else:
        return "SUSPICIOUS"

# ─── IDS STATE MACHINE ───────────────────────────────────
_kofn_prev_state = "NORMAL"


def _kofn_step(temp_status, flow_ok=True):
    """
    Mode K-dari-N untuk fase NORMAL dan UNDER_MONITORING.
    Serangan dikonfirmasi bila minimal K dari N sampel terakhir berstatus
    DOS INDICATED, sehingga satu sampel normal di tengah serangan
    putus-sambung tidak mereset hitungan. Fase setelah konfirmasi memakai
    logika asli. Mengembalikan None bila state di luar dua fase ini.
    """
    global IDS_STATE, IDS_ATTACK_COUNTER, IDS_CONFIRM_SHOWN, _kofn_prev_state

    with ids_lock:
        # Siklus baru: buang sisa sampel dari serangan sebelumnya.
        if IDS_STATE == "NORMAL" and _kofn_prev_state != "NORMAL":
            _ids_window.clear()
        _kofn_prev_state = IDS_STATE
        _ids_window.append(1 if temp_status == "DOS INDICATED" else 0)
        hits = sum(_ids_window)

        if IDS_STATE == "NORMAL":
            if temp_status == "DOS INDICATED":
                IDS_STATE = "UNDER_MONITORING"
                IDS_ATTACK_COUNTER = hits
                _kofn_prev_state = IDS_STATE
                return "UNDER MONITORING"
            IDS_ATTACK_COUNTER = 0
            return "NORMAL" if temp_status == "NORMAL" else "SUSPICIOUS"

        if IDS_STATE == "UNDER_MONITORING":
            IDS_ATTACK_COUNTER = hits
            if hits >= ATTACK_CONFIRM_THRESHOLD and not IDS_CONFIRM_SHOWN and not flow_ok:
                # Gerbang bukti jaringan: ML yakin DoS, tetapi tidak ada trafik
                # masuk ke ESP32. Tahan di UNDER MONITORING (bukan DoS).
                _gate_note_hold()
                return "UNDER MONITORING"
            if hits >= ATTACK_CONFIRM_THRESHOLD:
                if not IDS_CONFIRM_SHOWN:
                    IDS_STATE = "CONFIRM_DOS_ATTACK"
                    IDS_CONFIRM_SHOWN = True
                    _kofn_prev_state = IDS_STATE
                    return "CONFIRMED DOS ATTACK"
                IDS_STATE = "DOS_ATTACK"
                _kofn_prev_state = IDS_STATE
                return "DOS ATTACK IN PROGRESS"
            if hits == 0:
                IDS_STATE = "NORMAL"
                IDS_CONFIRM_SHOWN = False
                _kofn_prev_state = IDS_STATE
                return "NORMAL"
            return "UNDER MONITORING"

    return None


# ─── GERBANG KONFIRMASI: bukti trafik jaringan ───────────
# DoS baru dikonfirmasi bila ML (RF+XGB) DAN bukti jaringan sama-sama ada:
# counter nftables "garda_observe" (lalu lintas yang masuk lewat gateway ke
# ESP32, dari IP mana pun) >= GARDA_FLOW_MIN_PPS dalam GARDA_FLOW_FRESH_SECONDS
# terakhir. Mencegah alarm palsu saat WiFi lambat (RTT/jitter naik tanpa ada
# serangan, mis. case 21-12-2026 13:12:57). Bila counter nftables tidak
# terbaca, gerbang dibuka (fail-open) agar deteksi tidak pernah mati.
# GARDA_CONFIRM_REQUIRE_FLOW=0 mematikan gerbang (eksperimen ablation: ML saja).
CONFIRM_REQUIRE_FLOW = cfg("GARDA_CONFIRM_REQUIRE_FLOW", True)
_gate_hold_pending = False    # di-set state machine saat konfirmasi ditahan
_gate_hold_reported = False   # satu event DOS_CONFIRM_HELD per episode


def _confirm_gate_open():
    if not CONFIRM_REQUIRE_FLOW:
        return True
    with _flow_lock:
        if not _flow["available"]:
            return True
        last = _flow["last_active_at"]
        return last > 0 and time.monotonic() - last <= FLOW_FRESH_SECONDS


def _gate_note_hold():
    global _gate_hold_pending
    _gate_hold_pending = True


def update_ids_state(temp_status):
    global _gate_hold_pending, _gate_hold_reported
    flow_ok = _confirm_gate_open()
    _gate_hold_pending = False
    result = None
    if IDS_CONFIRM_MODE == "kofn":
        result = _kofn_step(temp_status, flow_ok)
    if result is None:
        result = _update_ids_state_consecutive(temp_status, flow_ok)

    with ids_lock:
        state_now = IDS_STATE
        counter = IDS_ATTACK_COUNTER
    if _gate_hold_pending and not _gate_hold_reported:
        _gate_hold_reported = True
        with _flow_lock:
            obs_pps = _flow["observe_pps"]
        logging.warning(
            "[IDS] Konfirmasi DoS DITAHAN: %d sampel DoS dari ML, tetapi "
            "tidak ada trafik masuk ke ESP32 (%.1f pps < %.1f pps).",
            counter, obs_pps, FLOW_MIN_PPS,
        )
        try:
            # XAI: mengapa ML yakin DoS walau tidak ada trafik masuk
            # (biasanya RTT/jitter dari WiFi lambat, bukan packet rate).
            xai_fields = xai_explain_window()
            emit_event(
                "DOS_CONFIRM_HELD", GARDA.status().get("active_case_id"),
                reason="no_ingress_traffic_to_protected_device",
                attack_counter=counter,
                attack_threshold=ATTACK_CONFIRM_THRESHOLD,
                flow_pps=obs_pps, flow_min_pps=FLOW_MIN_PPS,
                target_ip=IPS_PROTECTED_IP,
                **xai_fields,
            )
        except Exception:
            logging.exception("[IDS] Gagal mencatat DOS_CONFIRM_HELD")
    if state_now == "NORMAL" or result == "CONFIRMED DOS ATTACK":
        _gate_hold_reported = False
    return result


def _update_ids_state_consecutive(temp_status, flow_ok=True):
    global IDS_STATE, IDS_ATTACK_COUNTER, IDS_RECOVERY_COUNTER, IDS_CONFIRM_SHOWN

    with ids_lock:
        # Model tidak sepakat: jangan anggap sebagai bukti serangan.
        if temp_status == "SUSPICIOUS":
            if IDS_STATE == "UNDER_MONITORING":
                IDS_ATTACK_COUNTER = 0
                IDS_STATE = "NORMAL"
                IDS_CONFIRM_SHOWN = False
                return "SUSPICIOUS"

            if IDS_STATE == "RECOVERY_MONITORING":
                # Recovery harus terdiri dari NORMAL berturut-turut.
                IDS_RECOVERY_COUNTER = 0
                return "RECOVERY MONITORING"

            # Jika serangan sudah terkonfirmasi, pertahankan state.
            # Namun sampel ini tidak menambah counter IPS.
            return "SUSPICIOUS"

        if temp_status == "NORMAL":
            if IDS_STATE == "NORMAL":
                IDS_ATTACK_COUNTER = 0
                return "NORMAL"

            elif IDS_STATE == "UNDER_MONITORING":
                IDS_ATTACK_COUNTER = 0
                IDS_STATE = "NORMAL"
                return "NORMAL"

            elif IDS_STATE in ("CONFIRM_DOS_ATTACK", "DOS_ATTACK"):
                IDS_STATE = "RECOVERY_MONITORING"
                IDS_RECOVERY_COUNTER = 1
                IDS_ATTACK_COUNTER = 0
                return "RECOVERY MONITORING"

            elif IDS_STATE == "RECOVERY_MONITORING":
                IDS_RECOVERY_COUNTER += 1
                if IDS_RECOVERY_COUNTER >= RECOVERY_NORMAL_THRESHOLD:
                    IDS_STATE = "NORMAL"
                    IDS_ATTACK_COUNTER = 0
                    IDS_RECOVERY_COUNTER = 0
                    IDS_CONFIRM_SHOWN = False
                    return "NORMAL"
                return "RECOVERY MONITORING"

        elif temp_status == "DOS INDICATED":
            IDS_RECOVERY_COUNTER = 0

            if IDS_STATE == "NORMAL":
                IDS_STATE = "UNDER_MONITORING"
                IDS_ATTACK_COUNTER = 1
                return "UNDER MONITORING"

            elif IDS_STATE == "UNDER_MONITORING":
                IDS_ATTACK_COUNTER += 1
                if IDS_ATTACK_COUNTER >= ATTACK_CONFIRM_THRESHOLD:
                    if not IDS_CONFIRM_SHOWN and not flow_ok:
                        # Gerbang bukti jaringan: tahan di UNDER MONITORING.
                        _gate_note_hold()
                        return "UNDER MONITORING"
                    if not IDS_CONFIRM_SHOWN:
                        IDS_STATE = "CONFIRM_DOS_ATTACK"
                        IDS_CONFIRM_SHOWN = True
                        return "CONFIRMED DOS ATTACK"
                    else:
                        IDS_STATE = "DOS_ATTACK"
                        return "DOS ATTACK IN PROGRESS"
                return "UNDER MONITORING"

            elif IDS_STATE == "CONFIRM_DOS_ATTACK":
                IDS_STATE = "DOS_ATTACK"
                IDS_ATTACK_COUNTER += 1
                return "DOS ATTACK IN PROGRESS"

            elif IDS_STATE == "DOS_ATTACK":
                IDS_ATTACK_COUNTER += 1
                return "DOS ATTACK IN PROGRESS"

            elif IDS_STATE == "RECOVERY_MONITORING":
                IDS_STATE = "DOS_ATTACK"
                IDS_RECOVERY_COUNTER = 0
                IDS_ATTACK_COUNTER += 1
                return "DOS ATTACK IN PROGRESS"

    return "NORMAL"

# ─── WARNA STATE ─────────────────────────────────────────
def color_temp(s):
    m = {
        "NORMAL"       : f"{GR}🟢 NORMAL{R}",
        "DOS INDICATED": f"{RE}🔴 DOS INDICATED{R}",
        "SUSPICIOUS"   : f"{YE}🟡 SUSPICIOUS{R}",
    }
    return m.get(s, f"{YE}{s}{R}")

def color_final(s):
    m = {
        "NORMAL"               : f"{GR}🟢 NORMAL{R}",
        "UNDER MONITORING"     : f"{YE}🟡 UNDER MONITORING{R}",
        "CONFIRMED DOS ATTACK" : f"{RE}{BO}🚨 CONFIRMED DOS ATTACK{R}",
        "DOS ATTACK IN PROGRESS": f"{RE}{BO}🔴 DOS ATTACK IN PROGRESS{R}",
        "RECOVERY MONITORING"  : f"{CY}🔄 RECOVERY MONITORING{R}",
        "ML NOT READY"         : f"{MA}❌ ML NOT READY{R}",
    }
    return m.get(s, f"{YE}{s}{R}")

def color_rf(label):
    if label == "normal": return f"{GR}🟢 NORMAL{R}"
    if label == "dos"   : return f"{RE}🔴 DOS{R}"
    return f"{YE}🟡 ?{R}"

def color_xgb(label):
    if label == "normal": return f"{GR}🟢 NORMAL{R}"
    if label == "dos"   : return f"{RE}🔴 DOS{R}"
    return f"{YE}🟡 ?{R}"

def color_res(val):
    if val >= 85.0: return f"{RE}{BO}{val:.1f}%{R}"
    if val >= 60.0: return f"{YE}{val:.1f}%{R}"
    return f"{YE}{val:.1f}%{R}"

def color_net_health(val):
    """Warna terbalik untuk Network Health: tinggi = bagus (hijau)"""
    if val >= 90.0:
        return f"{GR}{val:.1f}%{R}"
    if val >= 70.0:
        return f"{YE}{val:.1f}%{R}"
    return f"{RE}{BO}{val:.1f}%{R}"

def color_net_bad(val):
    """Untuk loss/timeout: rendah = bagus"""
    if val <= 5.0:
        return f"{YE}{val:.1f}%{R}"
    if val <= 20.0:
        return f"{YE}{val:.1f}%{R}"
    return f"{RE}{BO}{val:.1f}%{R}"

# ─── DASHBOARD ───────────────────────────────────────────
def _strip_ansi(s):
    import re
    return re.sub(r'\x1b\[[0-9;]*m', '', str(s))

def _vlen(s):
    try:
        from wcwidth import wcswidth
        w = wcswidth(_strip_ansi(s))
        return w if w >= 0 else len(_strip_ansi(s))
    except ImportError:
        return len(_strip_ansi(s))

def _pad(s, width): return str(s) + " " * max(0, width - _vlen(s))
def _fit(s, width):
    s = str(s)
    if _vlen(s) <= width: return s
    return _strip_ansi(s)[:max(0, width - 1)] + "…"

def _bar(current, total, width=10, filled="█", empty="░"):
    total   = max(1, int(total))
    current = max(0, min(int(current), total))
    filled_n = round(width * current / total)
    return f"[{filled * filled_n}{empty * (width - filled_n)}] {current}/{total}"

def _color_action(action):
    a = str(action).replace("IGNORED_UNBLOCKED", "IGNORED+UNBLK")
    if a.startswith("BLOCK"):
        return f"{RE}{BO}{a}{R}"
    if a.startswith("IGNORED"):
        return f"{YE}{a}{R}"
    if a.startswith("ERROR"):
        return f"{RE}{a}{R}"
    return f"{GR}{a}{R}"


def print_ids_box(waktu, interval_ms, rtt_ms, jitter_ms, packet_rate,
                  rf_label, xgb_label, temp_status, final_status_str,
                  attack_ctr, recovery_ctr, device_id="unknown",
                  esp32_heap=0.0, esp32_cpu=0.0, pi_cpu=0.0, pi_mem=0.0,
                  http_success_rate=100.0, communication_loss=0.0,
                  timeout_rate=0.0, network_health=100.0, src_ip_display="-"):

    import shutil

    with ips_lock:
        _ips_action_now = ips_last_action
    with ips_counter_lock:
        _ips_ctr_now = IPS_ATTACK_COUNTER
    _blk = ips_block_info()
    _, _flow_now = flow_attribution()
    _tg = _telegram_heartbeat()
    if _tg.get("alive"):
        _tg_text = f"{GR}OK{R} antre {_tg.get('outbox_pending', 0)}"
    else:
        _tg_text = f"{RE}CONTROLLER MATI{R}"

    with _display_lock:
        _display_counters["total"] += 1
        fs = str(final_status_str).strip().upper()
        if fs == "NORMAL":
            _display_counters["normal"] += 1
        elif fs not in ("ML NOT READY", "RECOVERY MONITORING"):
            _display_counters["dos"] += 1
        out_total  = _display_counters["total"]
        out_normal = _display_counters["normal"]
        out_dos    = _display_counters["dos"]

    left_w  = 60
    mid_w   = 28
    right_w = 31

    term_w = shutil.get_terminal_size((129, 30)).columns
    if term_w < left_w + mid_w + right_w + 10:
        spare = max(0, term_w - 10)
        ratio = left_w + mid_w + right_w
        left_w  = max(48, round(spare * left_w  / ratio))
        mid_w   = max(24, round(spare * mid_w   / ratio))
        right_w = max(28, spare - left_w - mid_w)

    def top_border(): print(f"╔{'═'*(left_w+2)}╦{'═'*(mid_w+2)}╦{'═'*(right_w+2)}╗")
    def mid_border(): print(f"╠{'═'*(left_w+2)}╬{'═'*(mid_w+2)}╬{'═'*(right_w+2)}╣")
    def bot_border(): print(f"╚{'═'*(left_w+2)}╩{'═'*(mid_w+2)}╩{'═'*(right_w+2)}╝")
    def row(a="", b="", c=""):
        print(f"║ {_pad(_fit(a, left_w), left_w)} ║ {_pad(_fit(b, mid_w), mid_w)} ║ {_pad(_fit(c, right_w), right_w)} ║")

    left_rows = [
        f"{BO}{CY}TELEMETRY{R}",
        f"{YE}├{R} Interval       : {WHI}{interval_ms} ms{R}",
        f"{YE}├{R} RTT            : {WHI}{rtt_ms} ms{R}",
        f"{YE}├{R} Jitter         : {WHI}{jitter_ms} ms{R}",
        f"{YE}└{R} Packet Rate    : {WHI}{packet_rate:.1f} pps{R}",
        "",
        f"{BO}{CY}MACHINE LEARNING{R}",
        f"{YE}├{R} Random Forest  : {color_rf(rf_label)}",
        f"{YE}└{R} XGBoost        : {color_xgb(xgb_label)}",
        "",
        f"{BO}{CY}STATE MACHINE{R}",
        f"{YE}├{R} Temporary State : {color_temp(temp_status)}",
        f"{YE}├{R} Final State     : {color_final(final_status_str)}",
        f"{YE}├{R} Attack Counter  : {_bar(attack_ctr, ATTACK_CONFIRM_THRESHOLD)}",
        f"{YE}└{R} Recovery Counter: {_bar(recovery_ctr, RECOVERY_NORMAL_THRESHOLD)}",
    ]

    # ── Panel Tengah: IDS HEALTH + NETWORK QUALITY (baru) ──
    mid_rows = [
        f"{BO}{CY}IDS HEALTH{R}",
        f"{YE}├{R} ML Status       : {GR}READY{R}" if ML_READY else f"{YE}├{R} ML Status       : {RE}NOT READY{R}",
        f"{YE}├{R} Random Forest   : {GR}ACTIVE{R}" if ML_READY else f"{YE}├{R} Random Forest   : {RE}INACTIVE{R}",
        f"{YE}├{R} XGBoost         : {GR}ACTIVE{R}" if ML_READY else f"{YE}├{R} XGBoost         : {RE}INACTIVE{R}",
        f"{YE}├{R} CSV Writer      : {GR}ACTIVE{R}",
            f"{YE}└{R} Server          : {GR}ONLINE{R}",
        "",
        # ── NETWORK QUALITY panel baru, tepat di bawah IDS HEALTH ──
        f"{BO}{BL}NETWORK QUALITY{R}",
        f"{YE}├{R} {'HTTP Success':<15}: {color_net_health(http_success_rate)}",
        f"{YE}├{R} {'Comm Loss':<15}: {color_net_bad(communication_loss)}",
        f"{YE}├{R} {'Timeout Rate':<15}: {color_net_bad(timeout_rate)}",
        f"{YE}└{R} {'Net Health':<15}: {color_net_health(network_health)}",
        "",
        f"{BO}{RE}IPS RESPONSE{R}",
        f"{YE}├{R} Aksi    : {_color_action(_ips_action_now)}",
        f"{YE}├{R} Counter : {WHI}{_ips_ctr_now}/{IPS_ATTACK_THRESHOLD}{R}",
        f"{YE}├{R} Blokir  : {WHI}{human_duration(_blk['block_seconds'])}{R}"
        + (f" {YE}(ke-{_blk['offender_strike']}){R}" if _blk['offender_strike'] else ""),
        f"{YE}├{R} Trafik  : {WHI}{_flow_now.get('observe_pps', 0):.0f} pps{R}",
        f"{YE}└{R} Dibuang : "
        + (f"{RE}{_flow_now.get('drop_pps', 0):.0f} pps{R}" if _flow_now.get('drop_pps') else f"{GR}0 pps{R}"),
    ]

    normal_rate = (out_normal / out_total * 100.0) if out_total else 0.0
    dos_rate    = (out_dos    / out_total * 100.0) if out_total else 0.0
    right_rows = [
        f"{BO}{CY}IDS DETECTION STATS{R}",
        f"{YE}├{R} Processed Data   : {WHI}{out_total}{R}",
        f"{YE}├{R} Detected Normal  : {GR}{out_normal}{R}",
        f"{YE}├{R} Detected DoS     : {RE}{out_dos}{R}",
        f"{YE}├{R} Normal Rate      : {WHI}{normal_rate:.1f}%{R}",
        f"{YE}└{R} DoS Rate         : {WHI}{dos_rate:.1f}%{R}",
        "",
        f"{BO}{BL}SYSTEM RESOURCE{R}",
        f"{YE}├{R} ESP32 CPU        : {color_res(esp32_cpu)}",
        f"{YE}├{R} ESP32 Memory     : {color_res(esp32_heap)}",
        f"{YE}├{R} Pi CPU           : {color_res(pi_cpu)}",
        f"{YE}└{R} Pi Memory        : {color_res(pi_mem)}",
        "",
        f"{BO}{MA}ALERT & DATASET{R}",
        f"{YE}├{R} Telegram : {_tg_text}",
        f"{YE}├{R} Label    : {WHI}{current_label.upper()}{R}",
        f"{YE}├{R} Run      : {WHI}{(current_run_id or '-')[-13:]}{R}",
        f"{YE}└{R} Src IP   : {WHI}{src_ip_display}{R}",
    ]

    header_left  = f"{BO}{CY} STATEFUL IDS MONITOR{R}"
    header_mid   = f"{CY}LAST UPDATE:{R} {WHI}{waktu}{R}"
    header_right = f"{YE}DEVICE:{R} {WHI}{device_id}{R}"
    sub_left     = f"{MA}LIVE TELEMETRY → ML → STATEFUL IDS{R}"

    top_border()
    row(header_left, header_mid, header_right)
    row(sub_left)
    mid_border()

    max_rows = max(len(left_rows), len(mid_rows), len(right_rows))
    for i in range(max_rows):
        a = left_rows[i]  if i < len(left_rows)  else ""
        b = mid_rows[i]   if i < len(mid_rows)   else ""
        c = right_rows[i] if i < len(right_rows) else ""
        row(a, b, c)

    bot_border()

# ─── TOKEN HELPERS ───────────────────────────────────────
def _read_token(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _token_ok(supplied, path):
    expected = _read_token(path)
    return bool(expected) and secrets.compare_digest(supplied or "", expected)


def _operator_token_ok(supplied):
    """
    IGNORE hanya boleh dengan token operator. Bila file token operator belum
    dibuat (sebelum installer dijalankan), token uji lama masih diterima
    supaya tombol Telegram tetap berfungsi, dengan peringatan di log.
    """
    if _read_token(OPERATOR_TOKEN_PATH):
        return _token_ok(supplied, OPERATOR_TOKEN_PATH)
    logging.warning("[AUTH] %s belum ada; memakai token uji untuk operator.", OPERATOR_TOKEN_PATH)
    return _token_ok(supplied, IDS_TEST_TOKEN_PATH)


def _supplied_token():
    return request.headers.get("X-GARDA-Operator-Token") or request.headers.get("X-IDS-Test-Token", "")


# ─── ENDPOINT /register-test-client ──────────────────────
@app.route("/register-test-client", methods=["POST"])
def register_test_client():
    if not _token_ok(request.headers.get("X-IDS-Test-Token", ""), IDS_TEST_TOKEN_PATH):
        return jsonify({"ok": False, "error": "unauthorized"}), 401

    raw_ip = request.remote_addr or ""

    try:
        source = ipaddress.ip_address(raw_ip)
    except ValueError:
        return jsonify({"ok": False, "error": "invalid source IP"}), 400

    if str(source) not in IDS_TEST_ALLOWED_SOURCES:
        return jsonify({"ok": False, "error": "outside lab subnet"}), 403

    source_ip = str(source)

    if source_ip in IDS_TEST_PROTECTED_IPS:
        return jsonify({"ok": False, "error": "protected IP"}), 403

    global ids_test_source_ip, ids_test_registered_at

    with ids_test_state_lock:
        ids_test_source_ip = source_ip
        ids_test_registered_at = time.monotonic()

    return jsonify({
        "ok": True,
        "attacker_ip": source_ip,
        "expires_in": int(IDS_TEST_TTL_SECONDS)
    }), 200


@app.route("/health", methods=["GET"])
def health():
    return "ok", 200

# ─── ENDPOINT /data ──────────────────────────────────────
_NUMERIC_FIELDS = ("timestamp", "interval_ms", "rtt_ms", "jitter_ms", "packet_rate", "heap_usage", "cpu_load",
                   "http_success_rate", "communication_loss", "timeout_rate", "network_health")


@app.route("/data", methods=["POST"])
def terima_data():
    global current_label
    server_time = time.time()

    if DATA_ALLOWED_IPS and (request.remote_addr or "") not in DATA_ALLOWED_IPS:
        return jsonify({"status": "error", "error": "source not allowed"}), 403

    sig_ok = None
    if TELEMETRY_HMAC_KEY:
        supplied_sig = request.headers.get("X-GARDA-Signature", "")
        expected_sig = hmac.new(
            TELEMETRY_HMAC_KEY.encode("utf-8"), request.get_data(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(supplied_sig, expected_sig):
            _auth_stats["bad_signature"] += 1
            _auth_event("TELEMETRY_AUTH_FAILED", src_ip=request.remote_addr or "unknown",
                        reason="bad_signature" if supplied_sig else "missing_signature",
                        rejected_total=_auth_stats["bad_signature"])
            return jsonify({"status": "error", "error": "bad signature"}), 401
        sig_ok = True

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"status": "error"}), 400
    # Angka diperiksa SEBELUM nomor urut dicatat: sampel rusak tidak memakan seq
    # dan tidak pernah sampai ke model (NaN/teks -> 400, bukan 500).
    for _field in _NUMERIC_FIELDS:
        _v = data.get(_field, 0)
        if isinstance(_v, bool) or not isinstance(_v, (int, float)) or not math.isfinite(_v):
            return jsonify({"status": "error", "error": f"bad field: {_field}"}), 400

    device_id   = data.get("device_id",   "unknown")
    esp_ts      = data.get("timestamp",    0)

    # Fitur 4: nomor urut (boot + seq). Duplikat (percobaan ulang ESP32) tidak
    # diproses dua kali; replay dan boot lama ditolak.
    boot_id = data.get("boot")
    seq_no = data.get("seq")
    verdict, seq_gap = SEQ_GUARD.check(str(device_id), boot_id, seq_no)
    if verdict == "duplicate":
        return jsonify({"status": "duplicate"}), 200
    if verdict not in SEQ_ACCEPT:
        _auth_event("TELEMETRY_REPLAY_REJECTED", src_ip=request.remote_addr or "unknown",
                    reason=verdict, boot_id=str(boot_id)[:16], seq=seq_no,
                    rejected_total=SEQ_GUARD.counts.get(verdict, 0))
        return jsonify({"status": "error", "error": verdict}), (400 if verdict == "missing_seq" else 409)
    if verdict == "new_boot":
        try:
            emit_event("DEVICE_BOOT_SEEN", None, device_id=str(device_id), boot_id=str(boot_id)[:16],
                       seq=seq_no, fw_version=str(data.get("fw", ""))[:16])
        except Exception:
            logging.exception("[AUTH] gagal mencatat DEVICE_BOOT_SEEN")
    _auth_stats["accepted"] += 1

    interval_ms = int(data.get("interval_ms",  0))
    rtt_ms      = int(data.get("rtt_ms",       0))
    jitter_ms   = int(data.get("jitter_ms",    0))
    packet_rate = float(data.get("packet_rate",  0.0))
    probe_ok    = data.get("probe_ok")
    probe_ok    = int(probe_ok) if isinstance(probe_ok, (int, float)) else None
    fw_version  = str(data.get("fw", ""))[:16] or None

    esp32_heap_usage = float(data.get("heap_usage", 0.0))
    esp32_cpu_load   = float(data.get("cpu_load",   0.0))

    http_success_rate  = float(data.get("http_success_rate",  100.0))
    communication_loss = float(data.get("communication_loss",   0.0))
    timeout_rate       = float(data.get("timeout_rate",         0.0))
    network_health     = float(data.get("network_health",      100.0))

    pred_rf     = "unknown"
    pred_xgb    = "unknown"
    temp_status = "UNKNOWN"
    final_st    = "ML NOT READY"

    if ML_READY:
        X_live = pd.DataFrame([{
            "interval_ms": interval_ms,
            "rtt_ms"     : rtt_ms,
            "jitter_ms"  : jitter_ms,
            "packet_rate": packet_rate
        }], columns=FEATURE_COLS)

        pred_rf     = predict_rf(X_live)
        pred_xgb    = predict_xgb(X_live)
        temp_status = get_temporary_status(pred_rf, pred_xgb)
        _features   = (interval_ms, rtt_ms, jitter_ms, packet_rate)
        xai_observe_sample(_features, temp_status)
        final_st    = update_ids_state(temp_status)
        if temp_status == "NORMAL" and final_st == "NORMAL":
            xai_note_normal(_features)

    # Penjelasan XAI dihitung (sekali) hanya bila insiden dikonfirmasi.
    xai_once = _XaiOnce() if final_st in ("CONFIRMED DOS ATTACK", "DOS ATTACK IN PROGRESS") else None

    src_ip = "unknown"
    attribution = "none"

    # Atribusi flow berlaku di state apa pun: saat blokir aktif ESP32 sudah
    # pulih (state NORMAL), tetapi penyerang masih terlihat (dan dibuang) di
    # firewall. Atribusi registrasi hanya dipakai saat state serangan.
    flow_ip, _flow_info = flow_attribution()
    if flow_ip:
        # Lalu lintas penguji -> ESP32 benar-benar terlihat di firewall.
        src_ip = flow_ip
        attribution = "flow"
    elif final_st in ("CONFIRMED DOS ATTACK", "DOS ATTACK IN PROGRESS",
                      "RECOVERY MONITORING", "UNDER MONITORING"):
        with ids_test_state_lock:
            registered_ip = ids_test_source_ip
            registered_at = ids_test_registered_at

        if (
            registered_ip
            and time.monotonic() - registered_at <= IDS_TEST_TTL_SECONDS
        ):
            src_ip = registered_ip
            attribution = "registration"

    with ids_lock:
        obs_attack_counter = IDS_ATTACK_COUNTER
        obs_recovery_counter = IDS_RECOVERY_COUNTER

    case_id = GARDA.observe_state(
        final_status=final_st,
        src_ip=src_ip,
        device_id=str(device_id),
        rtt_ms=rtt_ms,
        interval_ms=interval_ms,
        jitter_ms=jitter_ms,
        packet_rate=packet_rate,
        rf_prediction=pred_rf,
        xgb_prediction=pred_xgb,
        attack_counter=obs_attack_counter,
        recovery_counter=obs_recovery_counter,
        explain=xai_once,
    )

    # Pertahankan log lama agar integrasi Wazuh tetap berjalan; tambahkan case_id.
    if final_st in ("CONFIRMED DOS ATTACK", "DOS ATTACK IN PROGRESS",
                    "RECOVERY MONITORING", "UNDER MONITORING"):
        xai_top = None
        if final_st == "CONFIRMED DOS ATTACK" and xai_once is not None and garda_xai is not None:
            xai_top = garda_xai.compact_token(xai_once())
        write_ids_alert(
            final_st.replace(" ", "_"),
            src_ip,
            rtt_ms,
            round(esp32_cpu_load, 1),
            device_id,
            case_id=case_id,
            xai_top=xai_top,
        )

    # Evaluasi counter IPS berdasarkan state IDS terakhir.
    ips_process_state(final_st, src_ip)
    with ips_counter_lock:
        obs_ips_counter = IPS_ATTACK_COUNTER
    with ips_lock:
        obs_ips_action = ips_last_action
    obs_block_status = ips_get_set_status_cached(IPS_NFT_SET)
    obs_cooldown_status = ips_get_set_status_cached(IPS_RECENT_SET)
    obs_block = ips_block_info()
    GARDA.observe_ips_action(
        case_id=case_id,
        ips_counter=obs_ips_counter,
        action=obs_ips_action,
        block_status=obs_block_status,
        cooldown_status=obs_cooldown_status,
        block_seconds=obs_block["block_seconds"],
        src_ip=src_ip,
        target_ip=IPS_PROTECTED_IP,
        offender=obs_block,
    )

    with _counters_lock:
        _counters["total"] += 1
        if current_label in _counters:
            _counters[current_label] += 1

    lk = current_label if current_label in _rolling else "normal"
    with _rolling_lock:
        for k, v in zip(FEATURE_COLS, [interval_ms, rtt_ms, jitter_ms, packet_rate]):
            _rolling[lk][k].append(v)

    with ids_lock:
        atk_ctr = IDS_ATTACK_COUNTER
        rec_ctr = IDS_RECOVERY_COUNTER

    pi_cpu_now, pi_mem_now = get_pi_resources()

    with _resource_lock:
        _last_resource["esp32_heap_usage"] = esp32_heap_usage
        _last_resource["esp32_cpu_load"]   = esp32_cpu_load
        _last_resource["pi_cpu"]           = pi_cpu_now
        _last_resource["pi_memory"]        = pi_mem_now

    waktu = datetime.fromtimestamp(server_time).strftime("%H:%M:%S")
    print_ids_box(
        waktu, interval_ms, rtt_ms, jitter_ms, packet_rate,
        pred_rf, pred_xgb, temp_status, final_st,
        atk_ctr, rec_ctr, device_id=device_id,
        esp32_heap=esp32_heap_usage, esp32_cpu=esp32_cpu_load,
        pi_cpu=pi_cpu_now, pi_mem=pi_mem_now,
        http_success_rate=http_success_rate, communication_loss=communication_loss,
        timeout_rate=timeout_rate, network_health=network_health,
        src_ip_display=f"{src_ip} ({ {'registration': 'reg'}.get(attribution, attribution)})",
    )

    row = {
        "timestamp_unix"   : round(server_time, 3),
        "timestamp_esp"    : int(esp_ts),
        "device_id"        : str(device_id),
        "interval_ms"      : interval_ms,
        "rtt_ms"           : rtt_ms,
        "jitter_ms"        : jitter_ms,
        "packet_rate"      : round(packet_rate, 2),
        "label_aktual"     : current_label,
        "prediksi_rf"      : pred_rf,
        "prediksi_xgb"     : pred_xgb,
        "temporary_status" : temp_status,
        "final_status"     : final_st,
        "attack_counter"   : atk_ctr,
        "recovery_counter" : rec_ctr,
        "esp32_heap_usage" : round(esp32_heap_usage, 1),
        "esp32_cpu_load"   : round(esp32_cpu_load,   1),
        "pi_cpu"           : round(pi_cpu_now,        1),
        "pi_memory"        : round(pi_mem_now,        1),
        "http_success_rate"  : round(http_success_rate,  1),
        "communication_loss" : round(communication_loss, 1),
        "timeout_rate"       : round(timeout_rate,       1),
        "network_health"     : round(network_health,     1),
    }
    gw = GATEWAY.snapshot()
    session_tag = current_session_tag()
    v2 = {
        "fw_version": fw_version, "boot_id": (str(boot_id)[:16] if boot_id is not None else None),
        "seq": seq_no if isinstance(seq_no, int) else None, "seq_gap": seq_gap,
        "probe_ok": probe_ok, "sig_ok": sig_ok,
        **gw,
        "block_active": obs_block_status, "ips_enabled": bool(IPS_ENABLED),
        "run_id": current_run_id, "scenario": current_scenario, "session": session_tag,
    }
    row.update(v2)
    _, flow_info = flow_attribution()
    GARDA.write_telemetry(
        row, case_id, src_ip,
        attribution=attribution,
        flow_pps=flow_info.get("observe_pps"),
        dropped_pps=flow_info.get("drop_pps"),
        ips_action=obs_ips_action,
        block_active=obs_block_status,
        label=current_label,
        run_id=current_run_id,
        scenario=current_scenario,
        ips_counter=obs_ips_counter,
        ips_threshold=IPS_ATTACK_THRESHOLD,
        ids_threshold=ATTACK_CONFIRM_THRESHOLD,
        recovery_threshold=RECOVERY_NORMAL_THRESHOLD,
        extra={k: v for k, v in v2.items()
               if k not in ("block_active", "run_id", "scenario")},
    )

    try:
        write_queue.put_nowait(row)
    except queue.Full:
        pass

    return jsonify({
        "status"           : "ok",
        "rf_detect"        : pred_rf,
        "xgb_detect"       : pred_xgb,
        "temporary_status" : temp_status,
        "final_status"     : final_st,
        "attack_counter"   : atk_ctr,
        "recovery_counter" : rec_ctr,
    }), 200

# ─── ENDPOINT /setlabel ──────────────────────────────────
@app.route("/setlabel", methods=["POST"])
def set_label():
    global current_label, current_run_id, current_scenario

    supplied = _supplied_token()
    if not (_token_ok(supplied, IDS_TEST_TOKEN_PATH) or _token_ok(supplied, OPERATOR_TOKEN_PATH)):
        return jsonify({"ok": False, "error": "unauthorized"}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("label"), str):
        return jsonify({"error": "JSON dengan field label wajib diisi"}), 400

    new_label = data["label"].strip().lower()
    if new_label not in ["normal", "dos"]:
        return jsonify({"error": "Label harus 'normal' atau 'dos'"}), 400

    previous_label = current_label
    current_label = new_label
    run_id = str(data.get("run_id", ""))[:64] or None
    scenario = str(data.get("scenario", ""))[:64] or None
    if new_label == "dos":
        current_run_id, current_scenario = run_id, scenario
    else:
        current_run_id, current_scenario = None, None
    try:
        # Ground truth eksperimen: setiap pergantian label tercatat dengan waktu.
        emit_event(
            "LABEL_CHANGED", None,
            label=new_label, previous_label=previous_label,
            run_id=run_id,
            scenario=scenario,
            source_ip=request.remote_addr,
        )
    except Exception:
        logging.exception("[LABEL] Gagal mencatat LABEL_CHANGED")
    color = GR if new_label == "normal" else RE
    print(f"\n{color}{BO}{'═'*50}{R}")
    print(f"{color}{BO}  📌 LABEL MODE → {new_label.upper()}{R}")
    print(f"{color}{BO}{'═'*50}{R}\n")
    response = {"status": "ok", "label": current_label}
    if new_label == "dos":
        # Info untuk skrip uji: bila IP penguji masih diblokir (tangga pelaku
        # berulang), trafik run ini akan dibuang firewall sejak awal.
        try:
            info = ips_block_info()
            response["ips"] = {
                "attacker_blocked": ips_get_block_status(),
                "offender_strikes": OFFENDERS.strikes(IPS_ATTACKER_IP),
                "next_block_seconds": info["next_block_seconds"],
                "block_ladder": info["block_ladder"],
            }
        except Exception:
            logging.exception("[LABEL] Gagal membaca status IPS")
    return jsonify(response), 200

# ─── ENDPOINT /ignore ─────────────────────────────────────
@app.route("/ignore", methods=["POST"])
def ignore_ips_attack():
    global IPS_IGNORE_ACTIVE, IPS_IGNORE_CASE_ID
    global IPS_BLOCK_TRIGGERED, ips_last_action

    if not _operator_token_ok(_supplied_token()):
        return jsonify({"ok": False, "error": "unauthorized"}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "invalid JSON"}), 400

    src_ip = str(data.get("src_ip", "")).strip()
    case_id = str(data.get("case_id", "")).strip()[:128]

    if src_ip != IPS_ATTACKER_IP:
        return jsonify({"ok": False, "error": "attacker IP not allowed"}), 403

    with ids_lock:
        current_state = IDS_STATE

    active_states = {
        "UNDER_MONITORING",
        "CONFIRM_DOS_ATTACK",
        "DOS_ATTACK",
        "RECOVERY_MONITORING",
    }

    # Blokir bisa masih aktif walaupun telemetri sudah NORMAL (penyerang
    # sudah dibuang di firewall), jadi IGNORE tetap diizinkan saat itu.
    if current_state not in active_states and ips_get_block_status() is not True:
        return jsonify({
            "ok": False,
            "error": "no active attack cycle",
            "ids_state": current_state
        }), 409

    # Aktifkan IGNORE terlebih dahulu agar tidak ada auto-block
    # baru ketika proses penghapusan elemen nftables berjalan.
    with ips_counter_lock:
        IPS_IGNORE_ACTIVE = True
        IPS_IGNORE_CASE_ID = case_id
        IPS_BLOCK_TRIGGERED = True

    with ips_lock:
        block_status = ips_get_block_status()
        cooldown_status = ips_get_set_status(IPS_RECENT_SET)

        if block_status is None or cooldown_status is None:
            ips_last_action = "ERROR_IGNORE_CHECK"
            logging.error("[IPS] IGNORE aktif, tetapi pemeriksaan nftables gagal.")
            return jsonify({
                "ok": False,
                "error": "cannot verify nftables state; IGNORE remains active"
            }), 500

        commands = []

        if block_status:
            commands.append(
                f"delete element inet {IPS_NFT_TABLE} "
                f"{IPS_NFT_SET} {{ {src_ip} }}"
            )

        if cooldown_status:
            commands.append(
                f"delete element inet {IPS_NFT_TABLE} "
                f"{IPS_RECENT_SET} {{ {src_ip} }}"
            )

        if commands:
            try:
                result = subprocess.run(
                    [
                        "/usr/bin/sudo", "-n", "/usr/sbin/nft",
                        "-f", "-"
                    ],
                    input="\n".join(commands) + "\n",
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False
                )
                ips_invalidate_set_cache()

                if result.returncode != 0:
                    ips_last_action = "ERROR_IGNORE_NFT"
                    logging.error(
                        "[IPS] Gagal menghapus blokir saat IGNORE: %s",
                        result.stderr.strip()
                    )
                    return jsonify({
                        "ok": False,
                        "error": "nftables removal failed; IGNORE remains active"
                    }), 500

            except Exception:
                ips_last_action = "ERROR_IGNORE_EXCEPTION"
                logging.exception("[IPS] Exception saat memproses IGNORE.")
                return jsonify({
                    "ok": False,
                    "error": "nftables exception; IGNORE remains active"
                }), 500

        ips_last_action = (
            "IGNORED_UNBLOCKED" if block_status else "IGNORED"
        )

    logging.warning(
        "[IPS] IGNORE diterapkan untuk case=%s IP=%s. "
        "Auto-block dinonaktifkan sampai IDS NORMAL.",
        case_id, src_ip
    )

    # Operator menyatakan insiden ini tidak perlu diblokir: riwayat
    # pelanggaran IP ini dihapus agar tidak menaikkan durasi blokir berikutnya.
    _offender_reset(src_ip, case_id or None, "operator_ignore")

    with ips_lock:
        action_now = ips_last_action
    return jsonify({
        "ok": True,
        "action": action_now,
        "attacker_ip": src_ip,
        "ignore_active": True,
        "ids_state": current_state
    }), 200


def _offender_reset(src_ip, case_id, reason, **extra):
    """Hapus riwayat pelanggaran IP dan catat event OFFENDER_RESET."""
    global ips_current_strike, ips_current_block_seconds
    try:
        removed = OFFENDERS.reset(src_ip)
        with ips_lock:
            ips_current_strike, ips_current_block_seconds = 0, int(IPS_BLOCK_LADDER[0])
        emit_event(
            "OFFENDER_RESET", case_id,
            src_ip=src_ip, reason=reason, removed_strikes=removed,
            block_ladder=OFFENDERS.ladder_text(), **extra,
        )
        logging.warning("[IPS] Riwayat pelanggaran %s dihapus (%s, %s strike).",
                        src_ip, reason, removed)
        return removed
    except Exception:
        logging.exception("[IPS] Gagal menghapus riwayat pelanggaran")
        return None


def _loopback_request():
    if any(request.headers.get(h) for h in _PROXY_HEADERS):
        return False
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


# ─── ENDPOINT /ips/reset (operator, hanya dari Pi sendiri) ─────
@app.route("/ips/reset", methods=["POST"])
def ips_reset():
    """
    Mulai bersih di antara run eksperimen: lepas blokir/memori pelaku
    berulang untuk IP penguji dan hapus riwayat pelanggarannya.
    Syarat: token operator, dari 127.0.0.1 (skrip garda-reset-ips), IDS
    NORMAL, dan penyerang tidak sedang mengirim (kecuali force=true).
    """
    global IPS_ATTACK_COUNTER, IPS_BLOCK_TRIGGERED, IPS_IGNORE_ACTIVE
    global IPS_IGNORE_CASE_ID, ips_last_action

    if not _loopback_request():
        return jsonify({"ok": False, "error": "local requests only"}), 403
    if not _operator_token_ok(_supplied_token()):
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "invalid JSON"}), 400
    src_ip = str(data.get("src_ip") or IPS_ATTACKER_IP).strip()
    force = bool(data.get("force", False))
    reason = str(data.get("reason") or "operator_reset")[:64]
    if src_ip != IPS_ATTACKER_IP:
        return jsonify({"ok": False, "error": "attacker IP not allowed"}), 403

    with ids_lock:
        current_state = IDS_STATE
    if current_state != "NORMAL":
        return jsonify({"ok": False, "error": "attack cycle active; use IGNORE",
                        "ids_state": current_state}), 409
    _, flow = flow_attribution()
    if not force and (flow.get("drop_pps") or 0) >= FLOW_MIN_PPS:
        return jsonify({"ok": False, "error": "attacker still sending while blocked",
                        "dropped_pps": flow.get("drop_pps")}), 409

    with ips_lock:
        block_status = ips_get_block_status()
        cooldown_status = ips_get_set_status(IPS_RECENT_SET)
        if block_status is None or cooldown_status is None:
            return jsonify({"ok": False, "error": "cannot verify nftables state"}), 500
        commands = []
        if block_status:
            commands.append(f"delete element inet {IPS_NFT_TABLE} {IPS_NFT_SET} {{ {src_ip} }}")
        if cooldown_status:
            commands.append(f"delete element inet {IPS_NFT_TABLE} {IPS_RECENT_SET} {{ {src_ip} }}")
        if commands:
            try:
                result = _nft_batch(commands)
            except Exception:
                logging.exception("[IPS] Exception saat reset")
                return jsonify({"ok": False, "error": "nftables exception"}), 500
            if result.returncode != 0:
                logging.error("[IPS] Reset gagal: %s", result.stderr.strip())
                return jsonify({"ok": False, "error": "nftables removal failed"}), 500
        if block_status:
            ips_last_action = "RESET_UNBLOCKED"
        elif ips_last_action in ("BLOCKED", "BLOCK_REFRESHED", "BLOCK_EXPIRED"):
            ips_last_action = "IDLE"

    with ips_counter_lock:
        IPS_ATTACK_COUNTER = 0
        IPS_BLOCK_TRIGGERED = False
        IPS_IGNORE_ACTIVE = False
        IPS_IGNORE_CASE_ID = None

    removed = _offender_reset(src_ip, GARDA.block_case_id() if block_status else None, reason,
                              block_removed=bool(block_status),
                              cooldown_removed=bool(cooldown_status), forced=force)
    return jsonify({
        "ok": True,
        "attacker_ip": src_ip,
        "block_removed": bool(block_status),
        "cooldown_removed": bool(cooldown_status),
        "removed_strikes": removed,
        "next_block_seconds": int(IPS_BLOCK_LADDER[0]),
    }), 200


# ─── ENDPOINT /status ────────────────────────────────────
@app.route("/status", methods=["GET"])
def status():
    with _counters_lock:
        total  = _counters["total"]
        normal = _counters["normal"]
        dos    = _counters["dos"]
    with ids_lock:
        ids_state = IDS_STATE
        atk_ctr   = IDS_ATTACK_COUNTER
        rec_ctr   = IDS_RECOVERY_COUNTER

    with ips_lock:
        last_action = ips_last_action
    with ips_counter_lock:
        ips_atk_ctr = IPS_ATTACK_COUNTER
        ips_triggered = IPS_BLOCK_TRIGGERED
        ips_ignored = IPS_IGNORE_ACTIVE
        ips_ignore_case = IPS_IGNORE_CASE_ID

    return jsonify({
        "server"           : "running",
        "ml_ready"         : ML_READY,
        "current_label"    : current_label,
        "total_data"       : total,
        "normal"           : normal,
        "dos"              : dos,
        "queue_pending"    : write_queue.qsize(),
        "ids_state"        : ids_state,
        "attack_counter"   : atk_ctr,
        "recovery_counter" : rec_ctr,
        "ips_attack_counter": ips_atk_ctr,
        "ips_attack_threshold": IPS_ATTACK_THRESHOLD,
        "ips_block_triggered": ips_triggered,
        "ips_ignore_active": ips_ignored,
        "ips_ignore_case_id": ips_ignore_case,
        "ips_last_action": last_action,
        "ips_block": ips_block_info(),
        "ips_extend_rule": {"min_drop_pps": FLOW_MIN_PPS, "consecutive_samples": IPS_EXTEND_SAMPLES,
                            "ignored_bursts": _extend_stats["ignored_bursts"]},
        "xai_ready": XAI_EXPLAINER is not None,
        "csv_file"         : CSV_FILE,
        "telemetry_auth"   : {"hmac_enabled": bool(TELEMETRY_HMAC_KEY), **_auth_stats,
                              "sequence": SEQ_GUARD.status()},
        "gateway"          : GATEWAY.status(),
        "session"          : current_session_tag(),
    }), 200

# ─── GARDA OBSERVABILITY READ-ONLY API ────────────────────
DASHBOARD_ALLOWED_NETS = [
    ipaddress.ip_network(x.strip(), strict=False)
    for x in cfg(
        "GARDA_DASHBOARD_ALLOWED_NETS",
        # Loopback sengaja TIDAK termasuk: tunnel seperti ngrok masuk lewat
        # 127.0.0.1 (temuan L5). Buka dashboard lewat IP LAN Pi.
        "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10",
    ).split(",") if x.strip()
]
_PROXY_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "Ngrok-Trace-Id",
                  "X-Forwarded-Host")


def _garda_api_private_only():
    # Permintaan lewat tunnel/proxy (misalnya ngrok) terlihat seperti
    # localhost, jadi header proxy membuatnya ditolak (temuan L5).
    if any(request.headers.get(h) for h in _PROXY_HEADERS):
        return False
    host = (request.host or "").lower()
    if any(x in host for x in ("ngrok", "trycloudflare", "loca.lt")):
        return False
    try:
        client_ip = ipaddress.ip_address(request.remote_addr or "")
    except ValueError:
        return False
    return any(client_ip in net for net in DASHBOARD_ALLOWED_NETS)


TELEGRAM_HEARTBEAT_FILE = cfg(
    "GARDA_TELEGRAM_HEARTBEAT", "/var/lib/garda-iot/telegram_heartbeat.json"
)


def _telegram_heartbeat():
    try:
        with open(TELEGRAM_HEARTBEAT_FILE, "r", encoding="utf-8") as f:
            hb = json.load(f)
        hb["age_seconds"] = round(max(0.0, time.time() - float(hb.get("unix", 0))), 1)
        hb["alive"] = hb["age_seconds"] <= 90
        return hb
    except (OSError, ValueError, TypeError):
        return {"alive": False, "age_seconds": None}


def _live_status():
    with ids_lock:
        ids_state, atk, rec = IDS_STATE, IDS_ATTACK_COUNTER, IDS_RECOVERY_COUNTER
    with ips_counter_lock:
        ips_ctr, ignore = IPS_ATTACK_COUNTER, IPS_IGNORE_ACTIVE
    with ips_lock:
        action = ips_last_action
    _, flow = flow_attribution()
    return {
        "ids_state": ids_state,
        "attack_counter": atk, "attack_threshold": ATTACK_CONFIRM_THRESHOLD,
        "recovery_counter": rec, "recovery_threshold": RECOVERY_NORMAL_THRESHOLD,
        "confirm_mode": IDS_CONFIRM_MODE,
        "ips_counter": ips_ctr, "ips_threshold": IPS_ATTACK_THRESHOLD,
        "ips_last_action": action, "ips_ignore_active": ignore,
        "ips_block": ips_block_info(),
        "offenders": OFFENDERS.snapshot(),
        "xai_ready": XAI_EXPLAINER is not None,
        "current_label": current_label,
        "flow": flow,
        "telegram": _telegram_heartbeat(),
    }


@app.route("/garda/dashboard", methods=["GET"])
def garda_dashboard():
    if not _garda_api_private_only():
        return jsonify({"error": "private network only"}), 403
    folder = _HERE if os.path.exists(os.path.join(_HERE, "dashboard.html")) else "/opt/garda-iot"
    return send_from_directory(folder, "dashboard.html")


@app.route("/garda/api/manager-health", methods=["POST"])
def garda_api_manager_health():
    if request.remote_addr != WAZUH_IP:
        return jsonify({"error": "manager source IP not allowed"}), 403
    try:
        with open("/etc/garda-iot/manager-health.token", "r", encoding="utf-8") as f:
            expected_token = f.read().strip()
    except OSError:
        expected_token = ""
    supplied_token = request.headers.get("X-GARDA-Health-Token", "")
    if not expected_token or not secrets.compare_digest(supplied_token, expected_token):
        return jsonify({"error": "unauthorized"}), 401
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid JSON"}), 400
    save_manager_health_report(payload, request.remote_addr)
    return jsonify({"ok": True}), 200


@app.route("/garda/api/summary", methods=["GET"])
def garda_api_summary():
    if not _garda_api_private_only():
        return jsonify({"error": "private network only"}), 403
    return jsonify(summary_snapshot()), 200


@app.route("/garda/api/status", methods=["GET"])
def garda_api_status():
    if not _garda_api_private_only():
        return jsonify({"error": "private network only"}), 403
    return jsonify({
        "server": "running",
        "observability": GARDA.status(),
        "health": health_snapshot(),
        "live": _live_status(),
    }), 200


@app.route("/garda/api/cases", methods=["GET"])
def garda_api_cases():
    if not _garda_api_private_only():
        return jsonify({"error": "private network only"}), 403
    show_all = request.args.get("all", "0").lower() in ("1", "true", "yes")
    return jsonify({"cases": cases_snapshot(
        int(request.args.get("limit", 200)), confirmed_only=not show_all
    )}), 200


@app.route("/garda/api/events", methods=["GET"])
def garda_api_events():
    if not _garda_api_private_only():
        return jsonify({"error": "private network only"}), 403
    return jsonify({"events": read_events(request.args.get("case_id"), request.args.get("limit", 500))}), 200


@app.route("/garda/api/telemetry", methods=["GET"])
def garda_api_telemetry():
    if not _garda_api_private_only():
        return jsonify({"error": "private network only"}), 403
    return jsonify({"telemetry": read_telemetry(request.args.get("case_id"), request.args.get("limit", 1000))}), 200


@app.route("/garda/api/audit", methods=["GET"])
def garda_api_audit():
    if not _garda_api_private_only():
        return jsonify({"error": "private network only"}), 403
    case_id = request.args.get("case_id", "").strip()
    if not case_id:
        return jsonify({"error": "case_id is required"}), 400
    return jsonify(operator_audit_snapshot(case_id)), 200


@app.route("/garda/api/firewall", methods=["GET"])
def garda_api_firewall():
    if not _garda_api_private_only():
        return jsonify({"error": "private network only"}), 403
    return jsonify(firewall_snapshot(
        attacker_ip=IPS_ATTACKER_IP,
        target_ip=IPS_PROTECTED_IP,
        table=IPS_NFT_TABLE,
        block_set=IPS_NFT_SET,
        cooldown_set=IPS_RECENT_SET,
    )), 200


# ─── MAIN ────────────────────────────────────────────────
if __name__ == "__main__":
    print(f"{CY}{'='*60}{R}")
    print(f"{BO}  🛡️  EDGE IDS SERVER v7.0 — RF + XGBoost + State Machine + Resource{R}")
    print(f"  Port            : {PORT}")
    print(f"  Log file        : {CSV_FILE}")
    print(f"  ML Status       : {f'{GR}READY{R}' if ML_READY else f'{RE}NOT READY{R}'}")
    print(f"  Attack threshold: {ATTACK_CONFIRM_THRESHOLD} hit berturut-turut")
    print(f"  Recovery thresh : {RECOVERY_NORMAL_THRESHOLD} normal berturut-turut")
    print(f"  Fitur           : INTERVAL | RTT | JITTER | PACKET RATE")
    print(f"  Resource Monitor: {f'{GR}psutil READY{R}' if PSUTIL_READY else f'{YE}psutil NOT FOUND — pip install psutil{R}'}")
    print(f"  XAI (SHAP)      : {f'{GR}READY{R}' if XAI_EXPLAINER is not None else f'{YE}OFF{R}'}")
    print(f"  Blokir bertingkat: {' → '.join(human_duration(s) for s in IPS_BLOCK_LADDER)} "
          f"(jendela {IPS_OFFENDER_WINDOW_SECONDS / 3600:g} jam)")
    print(f"{CY}{'='*60}{R}\n")

    try:
        from waitress import serve
        print(f"{GR}[Waitress] Listening 0.0.0.0:{PORT} — 4 threads{R}")
        print(f"{GR}[Waitress] Menunggu data dari ESP32...{R}\n")
        serve(app, host="0.0.0.0", port=PORT, threads=4, _quiet=True)
    except ImportError:
        print(f"{YE}[WARN] pip install waitress — pakai Flask dev server.{R}\n")
        import logging as _log
        _log.getLogger("werkzeug").setLevel(_log.ERROR)
        app.run(host="0.0.0.0", port=PORT, debug=False, use_reloader=False)

