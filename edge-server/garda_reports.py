#!/usr/bin/env python3
"""
GARDA-IoT · layanan unduh laporan & log (read-only)
===================================================

Layanan kecil terpisah dari server IDS (garda-ids). Ia hanya MEMBACA log yang
ditulis server (events.jsonl, telemetry.jsonl, dataset CSV), lalu menyusun
paket unduhan ZIP:

  * rentang waktu preset ala SOC (1/3/6 jam, shift 8/12 jam, harian, mingguan,
    2 mingguan, bulanan) atau rentang kustom,
  * dipecah per jam / shift 8 jam / hari / minggu (banyak file sekaligus),
  * per kategori (insiden & respons IPS, deteksi IDS, notifikasi SOC, aksi
    operator, eksperimen, sistem, telemetri ESP32, dataset ML),
  * format CSV (Excel), JSONL (asli, bisa di-ingest ulang ke SIEM) dan laporan
    HTML yang bisa dicetak ke PDF,
  * manifest.json + SHA256SUMS.txt untuk integritas bukti.

Karena terpisah, layanan ini bisa dipasang / di-restart tanpa menyentuh
garda-ids (deteksi tetap berjalan). Waktu kejadian diambil dari Raspberry Pi
(timestamp_unix), bukan dari Wazuh.

Jalankan:  python3 garda_reports.py            (port GARDA_REPORTS_PORT, bawaan 5080)
Halaman :  http://<ip-pi>:5080/
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import statistics
import sys
import tempfile
import threading
import time
import zipfile
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timedelta, timezone
from html import escape
from typing import Any, Iterable, Iterator

VERSION = "1.0"

# ---------------------------------------------------------------------------
# Konfigurasi (sama dengan server.py: /etc/garda-iot/garda.env + environment)
# ---------------------------------------------------------------------------


def _load_env_file(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                v = v.split(" #", 1)[0].strip().strip('"').strip("'")
                values[k.strip()] = v
    except OSError:
        pass
    return values


_ENV = _load_env_file(os.environ.get("GARDA_ENV_FILE", "/etc/garda-iot/garda.env"))


def cfg(key: str, default: Any) -> Any:
    value = os.environ.get(key, _ENV.get(key))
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


HERE = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = cfg("GARDA_LOG_DIR", "/var/log/garda-iot")
LIVE_DIR = cfg("GARDA_LIVE_DIR", HERE)
CSV_FILE = cfg("GARDA_CSV_FILE", "dataset_realtime_log.csv")
if not os.path.isabs(CSV_FILE):
    CSV_FILE = os.path.join(LIVE_DIR, CSV_FILE)
PORT = cfg("GARDA_REPORTS_PORT", 5080)
TMP_DIR = cfg("GARDA_REPORTS_TMP", tempfile.gettempdir())
MIN_FREE_BYTES = int(cfg("GARDA_REPORTS_MIN_FREE_MB", 512)) * 1024 * 1024
MAX_DAYS = cfg("GARDA_REPORTS_MAX_DAYS", 93)
MAX_PARTS = cfg("GARDA_REPORTS_MAX_PARTS", 400)
TZ_OFFSET_HOURS = cfg("GARDA_REPORTS_TZ_OFFSET", 7)      # WIB
TZ_NAME = cfg("GARDA_REPORTS_TZ_NAME", "WIB")
TZ = timezone(timedelta(hours=TZ_OFFSET_HOURS))
ALLOWED_NETS = [
    ipaddress.ip_network(x.strip(), strict=False)
    # Default HANYA Tailscale: tanpa login, jadi perangkat lain di WiFi rumah/kantor
    # tidak boleh mengunduh log keamanan dan dataset. Loopback juga tidak (jalur
    # tunnel, temuan L5). Tambah jaringan lain lewat GARDA_REPORTS_ALLOWED_NETS.
    for x in cfg("GARDA_REPORTS_ALLOWED_NETS", "100.64.0.0/10").split(",")
    if x.strip()
]
PROXY_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "Ngrok-Trace-Id", "X-Forwarded-Host")

EVENTS_BASE = os.path.join(LOG_DIR, "events.jsonl")
TELEMETRY_BASE = os.path.join(LOG_DIR, "telemetry.jsonl")

# Margin karena beberapa penulis (server, controller Telegram) menulis ke file
# yang sama: urutan baris hampir, tapi tidak persis, kronologis.
ORDER_SLACK = 120.0

# ---------------------------------------------------------------------------
# Kategori
# ---------------------------------------------------------------------------

CATEGORIES: "OrderedDict[str, dict[str, str]]" = OrderedDict([
    ("insiden", {"label": "Insiden & respons IPS", "source": "events",
                 "desc": "DoS terkonfirmasi, auto block, perpanjangan, blokir berakhir, unblock, pulih"}),
    ("deteksi", {"label": "Deteksi IDS", "source": "events",
                 "desc": "anomali ML, transisi state, konfirmasi yang ditahan gerbang trafik"}),
    ("notifikasi", {"label": "Notifikasi SOC (Telegram)", "source": "events",
                    "desc": "alert & laporan lanjutan terkirim/gagal, status bot"}),
    ("operator", {"label": "Aksi operator (audit)", "source": "events",
                  "desc": "IGNORE, tanpa respons, reset pelaku"}),
    ("eksperimen", {"label": "Eksperimen (label uji)", "source": "events",
                    "desc": "label normal/dos dari dos_attack.py (ground truth)"}),
    ("sistem", {"label": "Sistem", "source": "events",
                "desc": "restart, kesehatan manager, event lain"}),
    ("telemetri", {"label": "Telemetri ESP32", "source": "telemetry",
                   "desc": "interval, RTT, jitter, packet rate, state IDS, aksi IPS"}),
    ("dataset", {"label": "Dataset ML (CSV)", "source": "dataset",
                 "desc": "baris dataset_realtime_log.csv apa adanya (format latih model)"}),
])

DETECTION_EVENTS = {"ANOMALY_DETECTED", "ANOMALY_CLEARED", "DOS_CONFIRM_HELD", "STATE_TRANSITION"}
INCIDENT_EXTRA = {"RECOVERY_COMPLETE"}


def event_category(e: dict[str, Any]) -> str:
    name = str(e.get("event_name") or "")
    etype = str(e.get("event_type") or "")
    if name in DETECTION_EVENTS or etype == "state_transition":
        return "deteksi"
    if etype == "security_event" or name in INCIDENT_EXTRA:
        return "insiden"
    if etype == "notification_event" or name.startswith("TELEGRAM_"):
        return "notifikasi"
    if etype == "operator_action" or name.startswith("IGNORE") or name.startswith("OVERRIDE"):
        return "operator"
    if etype == "experiment_event" or name == "LABEL_CHANGED":
        return "eksperimen"
    return "sistem"


# Kolom CSV per kategori. Field lain disimpan di kolom detail_json supaya tidak
# ada data yang hilang, tetapi kolom tetap stabil untuk analisis.
EVENT_LEAD = ["waktu_lokal", "timestamp", "timestamp_unix", "event_type", "event_name", "case_id"]
EVENT_COLUMNS = {
    "insiden": EVENT_LEAD + ["src_ip", "target_ip", "device_id", "result", "reason",
                             "rtt_ms", "rf_prediction", "xgb_prediction", "ips_counter",
                             "block_duration_seconds", "observed_block_duration_seconds",
                             "dropped_pps", "block_age_seconds", "offender_strike", "escalated",
                             "mitre.ics.id", "mitre.enterprise.id", "d3fend.id",
                             "xai_top_feature", "xai_reason"],
    "deteksi": EVENT_LEAD + ["src_ip", "device_id", "detection_stage", "from_state", "to_state",
                             "attack_counter", "attack_threshold", "recovery_counter",
                             "flow_pps", "flow_min_pps", "reason", "xai_top_feature", "xai_reason"],
    "notifikasi": EVENT_LEAD + ["src_ip", "kind", "followup_type", "latency_seconds", "attempt",
                                "error", "source"],
    "operator": EVENT_LEAD + ["src_ip", "operator", "ignore_action", "reason", "source"],
    "eksperimen": EVENT_LEAD + ["label", "previous_label", "run_id", "scenario", "source_ip"],
    "sistem": EVENT_LEAD + ["src_ip", "reason", "note", "source"],
}
TELEMETRY_COLUMNS = [
    "waktu_lokal", "timestamp", "timestamp_unix", "device_id", "case_id", "final_state",
    "temporary_status", "interval_ms", "rtt_ms", "jitter_ms", "packet_rate_pps",
    "rf_prediction", "xgb_prediction", "attack_counter", "attack_threshold",
    "recovery_counter", "recovery_threshold", "ips_counter", "ips_threshold", "ips_action",
    "block_active", "src_ip", "attribution", "flow_pps", "dropped_pps", "label", "run_id",
    "scenario", "esp32_heap_usage", "esp32_cpu_load", "pi_cpu", "pi_memory",
    "http_success_rate", "communication_loss", "timeout_rate", "network_health",
]
TELEMETRY_AGG_COLUMNS = [
    "waktu_lokal", "timestamp_unix", "jendela_detik", "jumlah_sampel",
    "interval_ms_rata", "rtt_ms_rata", "rtt_ms_maks", "jitter_ms_rata", "jitter_ms_maks",
    "packet_rate_pps_rata", "packet_rate_pps_maks", "flow_pps_maks", "dropped_pps_maks",
    "ml_dos_sampel", "state_dominan", "state_serangan_sampel", "attack_counter_maks",
    "blokir_aktif_sampel", "label",
]
ATTACK_STATES = {"CONFIRMED DOS ATTACK", "DOS ATTACK IN PROGRESS"}

# ---------------------------------------------------------------------------
# Waktu & rentang
# ---------------------------------------------------------------------------

PRESETS = OrderedDict([
    ("1h", {"label": "1 jam", "seconds": 3600, "group": "Respons insiden"}),
    ("3h", {"label": "3 jam", "seconds": 3 * 3600, "group": "Respons insiden"}),
    ("6h", {"label": "6 jam", "seconds": 6 * 3600, "group": "Respons insiden"}),
    ("8h", {"label": "Shift 8 jam", "seconds": 8 * 3600, "group": "Shift SOC"}),
    ("12h", {"label": "Shift 12 jam", "seconds": 12 * 3600, "group": "Shift SOC"}),
    ("24h", {"label": "Harian 24 jam", "seconds": 24 * 3600, "group": "Periodik"}),
    ("7d", {"label": "Mingguan 7 hari", "seconds": 7 * 86400, "group": "Periodik"}),
    ("14d", {"label": "2 mingguan 14 hari", "seconds": 14 * 86400, "group": "Periodik"}),
    ("30d", {"label": "Bulanan 30 hari", "seconds": 30 * 86400, "group": "Periodik"}),
])
SPLITS = OrderedDict([
    ("none", {"label": "Satu paket", "seconds": 0}),
    ("1h", {"label": "Per jam", "seconds": 3600}),
    ("8h", {"label": "Per shift 8 jam", "seconds": 8 * 3600}),
    ("24h", {"label": "Per hari", "seconds": 86400}),
    ("7d", {"label": "Per minggu", "seconds": 7 * 86400}),
])
TEL_RES = OrderedDict([("raw", 0), ("10s", 10), ("60s", 60)])


def local_dt(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, TZ)


def fmt_local(ts: float | None, with_ms: bool = False) -> str:
    if ts is None:
        return ""
    d = local_dt(ts)
    s = d.strftime("%Y-%m-%d %H:%M:%S")
    if with_ms:
        s += f".{int(round((ts % 1) * 1000)) % 1000:03d}"
    return s


def parse_local(value: str) -> float:
    """'2026-12-22T08:00' / '2026-12-22 08:00:00' (waktu lokal) atau epoch."""
    value = (value or "").strip()
    if not value:
        raise ValueError("waktu kosong")
    if re.fullmatch(r"\d+(\.\d+)?", value):
        return float(value)
    value = value.replace(" ", "T")
    for fmtx in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmtx).replace(tzinfo=TZ).timestamp()
        except ValueError:
            continue
    try:
        d = datetime.fromisoformat(value)
        if d.tzinfo is None:
            d = d.replace(tzinfo=TZ)
        return d.timestamp()
    except ValueError as exc:
        raise ValueError(f"format waktu tidak dikenal: {value}") from exc


def align_floor(ts: float, step: int) -> float:
    """Batas periode dalam waktu lokal: jam, shift 00/08/16, tengah malam, Senin."""
    d = local_dt(ts)
    if step == 3600:
        d = d.replace(minute=0, second=0, microsecond=0)
    elif step == 8 * 3600:
        d = d.replace(hour=(d.hour // 8) * 8, minute=0, second=0, microsecond=0)
    elif step == 86400:
        d = d.replace(hour=0, minute=0, second=0, microsecond=0)
    elif step == 7 * 86400:
        d = (d - timedelta(days=d.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        return math.floor(ts / step) * step
    return d.timestamp()


def split_range(t0: float, t1: float, split: str) -> list[tuple[float, float]]:
    step = SPLITS[split]["seconds"]
    if not step:
        return [(t0, t1)]
    parts = []
    start = t0
    edge = align_floor(t0, step)
    while start < t1:
        edge = edge + step
        # Langkah 1 minggu/1 hari dihitung dari waktu lokal (tanpa DST di WIB).
        end = min(edge, t1)
        if end > start:
            parts.append((start, end))
        start = end
        if len(parts) > MAX_PARTS:
            raise ValueError(f"terlalu banyak bagian (> {MAX_PARTS}); pilih pecahan yang lebih besar")
    return parts


def part_name(a: float, b: float) -> str:
    da, db = local_dt(a), local_dt(b)
    midnight_a = (da.hour, da.minute, da.second) == (0, 0, 0)
    midnight_b = (db.hour, db.minute, db.second) == (0, 0, 0)
    if midnight_a and midnight_b and db - da == timedelta(days=1):
        return da.strftime("%Y-%m-%d")
    if da.date() == db.date() or (midnight_b and db - da <= timedelta(days=1)):
        end = "2400" if db.date() != da.date() else db.strftime("%H%M")
        return f"{da.strftime('%Y-%m-%d_%H%M')}-{end}"
    return f"{da.strftime('%Y-%m-%d_%H%M')}_sd_{db.strftime('%Y-%m-%d_%H%M')}"


# ---------------------------------------------------------------------------
# Membaca log secara efisien (binary search posisi awal di file urut waktu)
# ---------------------------------------------------------------------------

_TS_RE = re.compile(rb'"timestamp_unix"\s*:\s*([0-9]+(?:\.[0-9]+)?)')


def _line_ts_json(line: bytes) -> float | None:
    m = _TS_RE.search(line)
    return float(m.group(1)) if m else None


def _line_ts_csv(line: bytes) -> float | None:
    head = line.split(b",", 1)[0]
    try:
        return float(head)
    except ValueError:
        return None


def source_files(base: str) -> list[str]:
    """File log beserta hasil rotasi (base.N, base.N.gz, base-YYYYMMDD[.gz]),
    urut dari yang paling lama."""
    folder, name = os.path.split(base)
    try:
        entries = os.listdir(folder)
    except OSError:
        return []
    rotated = []
    for n in entries:
        if n == name or not n.startswith(name):
            continue
        rest = n[len(name):]
        if not re.fullmatch(r"[.-][0-9]+(\.gz)?", rest):
            continue
        path = os.path.join(folder, n)
        try:
            rotated.append((os.path.getmtime(path), path))
        except OSError:
            continue
    files = [p for _, p in sorted(rotated)]
    if os.path.exists(base):
        files.append(base)
    return files


def _seek_start(f, size: int, t: float, ts_of) -> int:
    """Offset awal baris pertama dengan ts >= t (perkiraan aman, ke kiri)."""
    lo, hi = 0, size
    while hi - lo > 65536:
        mid = (lo + hi) // 2
        f.seek(mid)
        f.readline()                      # buang baris terpotong
        ts = None
        pos = f.tell()
        for _ in range(50):               # lewati baris tanpa timestamp
            line = f.readline()
            if not line:
                break
            ts = ts_of(line)
            if ts is not None:
                break
        if ts is None or pos >= size:
            hi = mid
        elif ts < t:
            lo = mid
        else:
            hi = mid
    return lo


def iter_lines(base: str, t0: float, t1: float, kind: str = "json") -> Iterator[tuple[float, bytes]]:
    """(ts, baris mentah) dengan t0 <= ts < t1, dari semua file sumber."""
    ts_of = _line_ts_json if kind == "json" else _line_ts_csv
    for path in source_files(base):
        gz = path.endswith(".gz")
        try:
            f = gzip.open(path, "rb") if gz else open(path, "rb")
        except OSError:
            continue
        with f:
            if not gz:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                start = _seek_start(f, size, t0 - ORDER_SLACK, ts_of)
                f.seek(start)
                if start:
                    f.readline()
            beyond = 0
            for line in f:
                ts = ts_of(line)
                if ts is None:
                    continue
                if ts >= t1:
                    if ts >= t1 + ORDER_SLACK:
                        beyond += 1
                        if beyond > 20:
                            break
                    continue
                beyond = 0
                if ts >= t0:
                    yield ts, line.rstrip(b"\r\n")


def file_bounds(base: str, kind: str = "json") -> dict[str, Any]:
    files = source_files(base)
    ts_of = _line_ts_json if kind == "json" else _line_ts_csv
    size = 0
    first = last = None
    for p in files:
        try:
            size += os.path.getsize(p)
        except OSError:
            pass
    if files:
        try:
            opener = gzip.open if files[0].endswith(".gz") else open
            with opener(files[0], "rb") as f:
                for _ in range(200):
                    line = f.readline()
                    if not line:
                        break
                    first = ts_of(line)
                    if first is not None:
                        break
        except OSError:
            pass
        p = files[-1]
        if not p.endswith(".gz"):
            try:
                with open(p, "rb") as f:
                    f.seek(0, os.SEEK_END)
                    end = f.tell()
                    f.seek(max(0, end - 65536))
                    for line in reversed(f.read().splitlines()):
                        last = ts_of(line)
                        if last is not None:
                            break
            except OSError:
                pass
    return {"files": [os.path.basename(p) for p in files], "bytes": size, "first": first, "last": last}


# ---------------------------------------------------------------------------
# Konversi baris
# ---------------------------------------------------------------------------


def _flat_get(d: dict[str, Any], dotted: str) -> Any:
    cur: Any = d
    for k in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def _cell(v: Any) -> Any:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") and not re.fullmatch(r"-?[0-9.]+", v):
        # Cegah formula injection saat CSV dibuka di Excel.
        return "'" + v
    return v


def event_row(e: dict[str, Any], columns: list[str]) -> list[Any]:
    used_top = {c.split(".", 1)[0] for c in columns}
    row = []
    for c in columns:
        if c == "waktu_lokal":
            row.append(fmt_local(float(e.get("timestamp_unix") or 0), with_ms=True))
        else:
            row.append(_cell(_flat_get(e, c) if "." in c else e.get(c)))
    rest = {k: v for k, v in e.items() if k not in used_top and k not in ("producer", "schema_version")}
    # Field bersarang yang hanya sebagian dijadikan kolom (mis. mitre, xai) tetap utuh di detail.
    for c in columns:
        if "." in c:
            top = c.split(".", 1)[0]
            if isinstance(e.get(top), dict):
                rest[top] = e[top]
    row.append(json.dumps(rest, ensure_ascii=False, separators=(",", ":")) if rest else "")
    return row


def telemetry_row(r: dict[str, Any]) -> list[Any]:
    out = []
    for c in TELEMETRY_COLUMNS:
        if c == "waktu_lokal":
            out.append(fmt_local(float(r.get("timestamp_unix") or 0), with_ms=True))
        else:
            out.append(_cell(r.get(c)))
    return out


def _num(v: Any) -> float | None:
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) else None


class TelemetryAggregator:
    """Ringkas telemetri per jendela waktu (rata-rata, maksimum, hitungan)."""

    def __init__(self, window: int):
        self.window = window
        self.key = None
        self.reset()

    def reset(self):
        self.n = 0
        self.sums = defaultdict(float)
        self.cnts = defaultdict(int)
        self.maxs: dict[str, float] = {}
        self.states: Counter = Counter()
        self.ml_dos = 0
        self.attack = 0
        self.blocked = 0
        self.kmax = 0
        self.labels: Counter = Counter()

    def add(self, ts: float, r: dict[str, Any]) -> list[Any] | None:
        key = math.floor(ts / self.window) * self.window
        out = None
        if self.key is not None and key != self.key:
            out = self.flush()
        self.key = key
        self.n += 1
        for f in ("interval_ms", "rtt_ms", "jitter_ms", "packet_rate_pps", "flow_pps", "dropped_pps"):
            x = _num(r.get(f))
            if x is None:
                continue
            self.sums[f] += x
            self.cnts[f] += 1
            self.maxs[f] = max(self.maxs.get(f, x), x)
        st = r.get("final_state") or "?"
        self.states[st] += 1
        if st in ATTACK_STATES:
            self.attack += 1
        if r.get("rf_prediction") == "dos" and r.get("xgb_prediction") == "dos":
            self.ml_dos += 1
        if r.get("block_active") in (True, "true"):
            self.blocked += 1
        self.kmax = max(self.kmax, int(_num(r.get("attack_counter")) or 0))
        if r.get("label"):
            self.labels[r.get("label")] += 1
        return out

    def flush(self) -> list[Any] | None:
        if self.key is None or not self.n:
            return None

        def avg(f):
            return round(self.sums[f] / self.cnts[f], 2) if self.cnts[f] else ""

        def mx(f):
            return round(self.maxs[f], 2) if f in self.maxs else ""

        row = [fmt_local(self.key), self.key, self.window, self.n,
               avg("interval_ms"), avg("rtt_ms"), mx("rtt_ms"), avg("jitter_ms"), mx("jitter_ms"),
               avg("packet_rate_pps"), mx("packet_rate_pps"), mx("flow_pps"), mx("dropped_pps"),
               self.ml_dos, self.states.most_common(1)[0][0], self.attack, self.kmax, self.blocked,
               self.labels.most_common(1)[0][0] if self.labels else ""]
        self.reset()
        return row


# ---------------------------------------------------------------------------
# Ringkasan (laporan)
# ---------------------------------------------------------------------------


def _stats(values: list[float]) -> dict[str, Any]:
    v = [x for x in values if x is not None]
    if not v:
        return {"n": 0, "mean": None, "median": None, "min": None, "max": None}
    return {"n": len(v), "mean": round(statistics.fmean(v), 2), "median": round(statistics.median(v), 2),
            "min": round(min(v), 2), "max": round(max(v), 2)}


class Summary:
    """Dihitung dari SEMUA event & telemetri di rentang (bukan hanya kategori
    yang dipilih), supaya angka laporan selalu lengkap."""

    def __init__(self, t0: float, t1: float):
        self.t0, self.t1 = t0, t1
        self.event_counts: Counter = Counter()
        self.cat_counts: Counter = Counter()
        self.cases: dict[str, dict[str, Any]] = {}
        self.runs: list[dict[str, Any]] = []
        self._open_run: dict[str, Any] | None = None
        self.tel_n = 0
        self.tel_first = self.tel_last = None
        self.tel_gaps: list[float] = []
        self._tel_prev = None
        self.state_counts: Counter = Counter()
        self.ml_dos_samples = 0
        self.ml_dos_normal_label = 0
        self.normal_label_samples = 0
        self.held = 0
        self.telegram_errors = 0

    # -- event -----------------------------------------------------------------
    def add_event(self, ts: float, e: dict[str, Any]):
        name = e.get("event_name") or "?"
        self.event_counts[name] += 1
        self.cat_counts[event_category(e)] += 1
        cid = e.get("case_id")
        if name == "DOS_CONFIRM_HELD":
            self.held += 1
        if name == "TELEGRAM_POLL_ERROR":
            self.telegram_errors += 1
        if name == "LABEL_CHANGED":
            if e.get("label") == "dos":
                self._open_run = {"run_id": e.get("run_id"), "scenario": e.get("scenario"),
                                  "start": ts, "end": None, "confirm": None, "block": None}
                self.runs.append(self._open_run)
            elif self._open_run is not None:
                self._open_run["end"] = ts
                self._open_run = None
        if self._open_run is not None:
            if name == "DOS_CONFIRMED" and self._open_run["confirm"] is None:
                self._open_run["confirm"] = ts
            if name == "AUTO_BLOCK" and self._open_run["block"] is None:
                self._open_run["block"] = ts
        if not cid:
            return
        c = self.cases.setdefault(cid, {"case_id": cid, "first_anomaly": None, "confirmed": None,
                                        "telegram": None, "telegram_failed": 0, "auto_block": None,
                                        "block_end": None, "block_end_event": None, "recovered": None,
                                        "extended": 0, "src_ip": None, "block_seconds": None,
                                        "strike": None, "xai": None, "mitre": None, "held": False,
                                        "ignored": False, "no_response": False})
        if e.get("src_ip") and e.get("src_ip") != "unknown" and not c["src_ip"]:
            c["src_ip"] = e.get("src_ip")
        if name == "ANOMALY_DETECTED" and c["first_anomaly"] is None:
            c["first_anomaly"] = ts
        elif name == "DOS_CONFIRMED" and c["confirmed"] is None:
            c["confirmed"] = ts
            m = e.get("mitre") or {}
            c["mitre"] = "/".join(x for x in ((m.get("ics") or {}).get("id"),
                                               (m.get("enterprise") or {}).get("id")) if x) or None
            c["xai"] = e.get("xai_reason") or e.get("xai_top_feature")
        elif name == "DOS_CONFIRM_HELD":
            c["held"] = True
            c["xai"] = c["xai"] or e.get("xai_reason")
        elif name == "TELEGRAM_ALERT_SENT" and c["telegram"] is None:
            c["telegram"] = ts
        elif name == "TELEGRAM_ALERT_FAILED":
            c["telegram_failed"] += 1
        elif name == "AUTO_BLOCK" and c["auto_block"] is None:
            c["auto_block"] = ts
            c["block_seconds"] = e.get("block_duration_seconds")
            c["strike"] = e.get("offender_strike")
        elif name == "BLOCK_EXTENDED":
            c["extended"] += 1
        elif name in ("BLOCK_EXPIRED", "UNBLOCK_APPLIED", "BLOCK_NO_LONGER_ACTIVE"):
            c["block_end"], c["block_end_event"] = ts, name
        elif name == "RECOVERY_COMPLETE" and c["recovered"] is None:
            c["recovered"] = ts
        elif name.startswith("IGNORE_APPLIED"):
            c["ignored"] = True
        elif name == "EXPIRED_NO_ACTION":
            c["no_response"] = True

    # -- telemetri -------------------------------------------------------------
    def add_telemetry(self, ts: float, r: dict[str, Any]):
        self.tel_n += 1
        if self.tel_first is None:
            self.tel_first = ts
        if self._tel_prev is not None and ts - self._tel_prev > 10.0:
            self.tel_gaps.append(ts - self._tel_prev)
        if self._tel_prev is None or ts > self._tel_prev:
            self._tel_prev = ts
        self.tel_last = ts
        st = r.get("final_state") or "?"
        self.state_counts[st] += 1
        ml = r.get("rf_prediction") == "dos" and r.get("xgb_prediction") == "dos"
        if ml:
            self.ml_dos_samples += 1
        if r.get("label") == "normal" and not r.get("block_active") in (True, "true"):
            self.normal_label_samples += 1
            if ml:
                self.ml_dos_normal_label += 1

    # -- hasil -----------------------------------------------------------------
    def result(self) -> dict[str, Any]:
        incidents = [c for c in self.cases.values() if c["confirmed"] is not None]
        incidents.sort(key=lambda c: c["confirmed"])
        episodes = [c for c in self.cases.values() if c["first_anomaly"] is not None]

        def d(a, b):
            return (b - a) if a is not None and b is not None and b >= a else None

        tta = [d(c["first_anomaly"], c["confirmed"]) for c in incidents]
        ttb = [d(c["confirmed"], c["auto_block"]) for c in incidents]
        ttn = [d(c["confirmed"], c["telegram"]) for c in incidents]
        ttr = [d(c["confirmed"], c["recovered"]) for c in incidents]
        blk = [d(c["auto_block"], c["block_end"]) for c in incidents]
        runs = [r for r in self.runs]
        ttd_run = [d(r["start"], r["confirm"]) for r in runs]
        ttb_run = [d(r["start"], r["block"]) for r in runs]
        sent = self.event_counts.get("TELEGRAM_ALERT_SENT", 0)
        failed = self.event_counts.get("TELEGRAM_ALERT_FAILED", 0)
        span = self.t1 - self.t0
        expected = None
        cover = None
        if self.tel_n and self.tel_first is not None and self.tel_last is not None:
            gap_total = sum(self.tel_gaps)
            covered = max(0.0, min(self.tel_last, self.t1) - max(self.tel_first, self.t0)) - gap_total
            lead = max(0.0, self.tel_first - self.t0)
            tail = max(0.0, self.t1 - self.tel_last)
            cover = max(0.0, min(1.0, covered / span)) if span > 0 else None
            expected = {"lead_missing_s": round(lead, 1), "tail_missing_s": round(tail, 1)}
        filt = None
        if episodes:
            filt = 1.0 - (len(incidents) / len(episodes))
        return {
            "periode": {"dari": fmt_local(self.t0), "sampai": fmt_local(self.t1),
                        "dari_unix": self.t0, "sampai_unix": self.t1, "zona": TZ_NAME,
                        "durasi_jam": round(span / 3600, 2)},
            "kpi": {
                "insiden_dos_terkonfirmasi": len(incidents),
                "konfirmasi_ditahan_gerbang_trafik": self.held,
                "episode_anomali_ml": len(episodes),
                "disaring_lapisan_stateful_persen": round(100 * filt, 2) if filt is not None else None,
                "auto_block": self.event_counts.get("AUTO_BLOCK", 0),
                "auto_block_gagal": self.event_counts.get("AUTO_BLOCK_FAILED", 0),
                "blokir_diperpanjang": self.event_counts.get("BLOCK_EXTENDED", 0),
                "telegram_alert_terkirim": sent,
                "telegram_alert_gagal": failed,
                "telegram_keterkiriman_persen": round(100 * sent / (sent + failed), 2) if sent + failed else None,
                "telegram_gangguan_koneksi": self.telegram_errors,
                "ignore_operator": sum(1 for c in incidents if c["ignored"]),
                "tanpa_respons_operator": sum(1 for c in incidents if c["no_response"]),
                "run_uji_dos": len(runs),
            },
            "waktu_detik": {
                "anomali_ke_konfirmasi": _stats(tta),
                "konfirmasi_ke_telegram": _stats(ttn),
                "konfirmasi_ke_blokir": _stats(ttb),
                "konfirmasi_ke_pulih": _stats(ttr),
                "lama_blokir": _stats(blk),
                "awal_serangan_ke_konfirmasi": _stats(ttd_run),
                "awal_serangan_ke_blokir": _stats(ttb_run),
            },
            "telemetri": {
                "sampel": self.tel_n,
                "laju_per_detik": round(self.tel_n / span, 3) if span > 0 else None,
                "jeda_lebih_10s": len(self.tel_gaps),
                "jeda_terpanjang_s": round(max(self.tel_gaps), 1) if self.tel_gaps else 0,
                "cakupan_persen": round(100 * cover, 2) if cover is not None else None,
                "awal_akhir": expected,
                "state": dict(self.state_counts.most_common()),
                "ml_dos_sampel": self.ml_dos_samples,
                "ml_dos_pada_label_normal": self.ml_dos_normal_label,
                "sampel_label_normal": self.normal_label_samples,
                "fpr_sampel_ml_persen": (round(100 * self.ml_dos_normal_label / self.normal_label_samples, 2)
                                         if self.normal_label_samples else None),
            },
            "event": dict(self.event_counts.most_common()),
            "kategori": dict(self.cat_counts),
            "insiden": [{
                "case_id": c["case_id"], "src_ip": c["src_ip"] or "unknown",
                "terkonfirmasi": fmt_local(c["confirmed"]),
                "anomali_ke_konfirmasi_s": _r(d(c["first_anomaly"], c["confirmed"])),
                "telegram_s": _r(d(c["confirmed"], c["telegram"])),
                "blokir_s": _r(d(c["confirmed"], c["auto_block"])),
                "pulih_s": _r(d(c["confirmed"], c["recovered"])),
                "lama_blokir_s": _r(d(c["auto_block"], c["block_end"])),
                "akhir_blokir": c["block_end_event"] or "",
                "diperpanjang": c["extended"], "pelanggaran_ke": c["strike"],
                "blokir_awal_s": c["block_seconds"], "mitre": c["mitre"] or "",
                "alasan_xai": c["xai"] or "", "ignore": c["ignored"], "tanpa_respons": c["no_response"],
            } for c in incidents],
            "run_uji": [{
                "run_id": r["run_id"], "skenario": r["scenario"], "mulai": fmt_local(r["start"]),
                "selesai": fmt_local(r["end"]), "deteksi_s": _r(d(r["start"], r["confirm"])),
                "blokir_s": _r(d(r["start"], r["block"])),
            } for r in runs],
        }


def _r(x: float | None, n: int = 2) -> float | None:
    return None if x is None else round(x, n)


# ---------------------------------------------------------------------------
# Laporan HTML (bisa dicetak ke PDF dari browser)
# ---------------------------------------------------------------------------

MITRE_ROWS = [
    ("MITRE ATT&CK for ICS", "T0814", "Denial of Service", "Inhibit Response Function (TA0107)",
     "Banjir HTTP ke ESP32 membuat perangkat tidak merespons"),
    ("MITRE ATT&CK Enterprise", "T1499.002", "Endpoint DoS: Service Exhaustion Flood", "Impact (TA0040)",
     "Teknik yang diuji dos_attack.py"),
    ("MITRE D3FEND", "D3-ITF", "Inbound Traffic Filtering", "Isolate",
     "Respons IPS: IP penyerang dimasukkan ke set blokir nftables"),
]


def _fmt_s(v: Any) -> str:
    if v is None or v == "":
        return "–"
    if isinstance(v, float):
        return f"{v:.1f}".replace(".", ",")
    return escape(str(v))


def render_report_html(summary: dict[str, Any], meta: dict[str, Any]) -> str:
    k, w, t = summary["kpi"], summary["waktu_detik"], summary["telemetri"]
    p = summary["periode"]

    def kpi(label, value, note=""):
        return (f'<div class="kpi"><div class="kv">{_fmt_s(value)}</div><div class="kl">{escape(label)}</div>'
                + (f'<div class="kn">{escape(note)}</div>' if note else "") + "</div>")

    def srow(label, s):
        return (f"<tr><td>{escape(label)}</td><td class=n>{s['n']}</td><td class=n>{_fmt_s(s['mean'])}</td>"
                f"<td class=n>{_fmt_s(s['median'])}</td><td class=n>{_fmt_s(s['min'])}</td>"
                f"<td class=n>{_fmt_s(s['max'])}</td></tr>")

    inc_rows = "".join(
        f"<tr><td class=m>{escape(i['case_id'])}</td><td class=m>{escape(i['terkonfirmasi'])}</td>"
        f"<td class=m>{escape(i['src_ip'])}</td><td class=n>{_fmt_s(i['anomali_ke_konfirmasi_s'])}</td>"
        f"<td class=n>{_fmt_s(i['telegram_s'])}</td><td class=n>{_fmt_s(i['blokir_s'])}</td>"
        f"<td class=n>{_fmt_s(i['lama_blokir_s'])}</td><td class=n>{i['diperpanjang']}</td>"
        f"<td class=n>{_fmt_s(i['pulih_s'])}</td><td>{escape(i['mitre'])}</td>"
        f"<td class=x>{escape(str(i['alasan_xai'])[:160])}</td></tr>"
        for i in summary["insiden"]) or '<tr><td colspan=11 class=empty>Tidak ada DoS terkonfirmasi pada periode ini.</td></tr>'
    run_rows = "".join(
        f"<tr><td class=m>{escape(str(r['run_id']))}</td><td>{escape(str(r['skenario'] or ''))}</td>"
        f"<td class=m>{escape(r['mulai'])}</td><td class=m>{escape(r['selesai'])}</td>"
        f"<td class=n>{_fmt_s(r['deteksi_s'])}</td><td class=n>{_fmt_s(r['blokir_s'])}</td></tr>"
        for r in summary["run_uji"])
    state_rows = "".join(f"<tr><td>{escape(s)}</td><td class=n>{n}</td><td class=n>{_fmt_s(100 * n / t['sampel'] if t['sampel'] else None)}</td></tr>"
                         for s, n in t["state"].items())
    ev_rows = "".join(f"<tr><td class=m>{escape(n)}</td><td class=n>{c}</td></tr>" for n, c in summary["event"].items())
    mitre_rows = "".join(f"<tr><td>{escape(a)}</td><td class=m>{escape(b)}</td><td>{escape(c)}</td><td>{escape(d)}</td><td>{escape(e)}</td></tr>"
                         for a, b, c, d, e in MITRE_ROWS)
    sel = ", ".join(CATEGORIES[c]["label"] for c in meta.get("kategori", []) if c in CATEGORIES)
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<title>Laporan GARDA-IoT · {escape(p['dari'])} – {escape(p['sampai'])}</title>
<style>
:root{{--ink:#0f1726;--mut:#5b6b82;--line:#d5dde8;--acc:#0e7490;--bad:#b42335;--ok:#11734f}}
*{{box-sizing:border-box}}body{{margin:0;font:13px/1.5 Inter,"Segoe UI",system-ui,sans-serif;color:var(--ink);background:#fff}}
.page{{max-width:1080px;margin:0 auto;padding:32px 36px}}
.mono,.m{{font-family:"JetBrains Mono",Consolas,ui-monospace,monospace;font-variant-numeric:tabular-nums}}
header{{display:flex;justify-content:space-between;align-items:flex-end;border-bottom:2px solid var(--ink);padding-bottom:12px;margin-bottom:18px}}
.eyebrow{{font:600 10px/1 "JetBrains Mono",Consolas,monospace;letter-spacing:.18em;color:var(--acc);text-transform:uppercase}}
h1{{font-size:22px;margin:6px 0 2px;letter-spacing:-.02em}}h2{{font-size:14px;margin:26px 0 8px;letter-spacing:.02em;text-transform:uppercase}}
.meta{{text-align:right;color:var(--mut);font-size:11px}}.meta b{{color:var(--ink)}}
.kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:0;border:1px solid var(--line)}}
.kpi{{padding:12px 14px;border-right:1px solid var(--line);border-bottom:1px solid var(--line)}}.kpi:nth-child(4n){{border-right:0}}
.kv{{font:700 22px/1.1 "JetBrains Mono",Consolas,monospace}}.kl{{color:var(--mut);font-size:11px;margin-top:4px}}.kn{{color:var(--mut);font-size:10px}}
table{{width:100%;border-collapse:collapse;font-size:11.5px}}th{{text-align:left;font-weight:600;color:var(--mut);border-bottom:1px solid var(--ink);padding:6px 6px}}
td{{border-bottom:1px solid var(--line);padding:5px 6px;vertical-align:top}}td.n,th.n{{text-align:right;font-family:"JetBrains Mono",Consolas,monospace}}
td.x{{color:var(--mut);font-size:10.5px}}td.empty{{color:var(--mut);text-align:center;padding:14px}}
.note{{color:var(--mut);font-size:11px;border-left:2px solid var(--line);padding-left:10px;margin:8px 0}}
.two{{display:grid;grid-template-columns:1fr 1fr;gap:22px}}
footer{{margin-top:28px;border-top:1px solid var(--line);padding-top:10px;color:var(--mut);font-size:10.5px;display:flex;justify-content:space-between}}
@media print{{.page{{padding:0}}h2{{break-after:avoid}}tr{{break-inside:avoid}}}}
</style></head><body><div class="page">
<header><div><div class="eyebrow">GARDA-IoT · Laporan SOC</div><h1>Laporan keamanan {escape(p['dari'])} – {escape(p['sampai'])} {escape(p['zona'])}</h1>
<div style="color:var(--mut)">Edge IDS/IPS ESP32 · Raspberry Pi 5 · durasi {_fmt_s(p['durasi_jam'])} jam</div></div>
<div class="meta">Dibuat <b class="mono">{escape(meta['dibuat'])}</b><br>Sumber waktu: jam Raspberry Pi<br>Paket: {escape(meta.get('paket',''))}</div></header>

<h2>Ringkasan</h2>
<div class="kpis">
{kpi('DoS terkonfirmasi', k['insiden_dos_terkonfirmasi'])}
{kpi('Episode anomali ML', k['episode_anomali_ml'])}
{kpi('Disaring lapisan stateful (%)', k['disaring_lapisan_stateful_persen'], 'episode yang tidak menjadi DoS')}
{kpi('Konfirmasi ditahan (tanpa trafik)', k['konfirmasi_ditahan_gerbang_trafik'])}
{kpi('Auto block', k['auto_block'], f"gagal {k['auto_block_gagal']} · diperpanjang {k['blokir_diperpanjang']}")}
{kpi('Alert Telegram terkirim', k['telegram_alert_terkirim'], f"gagal {k['telegram_alert_gagal']}")}
{kpi('Keterkiriman Telegram (%)', k['telegram_keterkiriman_persen'])}
{kpi('Run uji DoS', k['run_uji_dos'], 'dari label dos_attack.py')}
</div>

<h2>Waktu respons (detik)</h2>
<table><thead><tr><th>Ukuran</th><th class=n>n</th><th class=n>Rata-rata</th><th class=n>Median</th><th class=n>Min</th><th class=n>Maks</th></tr></thead><tbody>
{srow('Awal serangan uji → DoS terkonfirmasi', w['awal_serangan_ke_konfirmasi'])}
{srow('Awal serangan uji → auto block', w['awal_serangan_ke_blokir'])}
{srow('Anomali pertama → DoS terkonfirmasi', w['anomali_ke_konfirmasi'])}
{srow('DoS terkonfirmasi → alert Telegram', w['konfirmasi_ke_telegram'])}
{srow('DoS terkonfirmasi → auto block', w['konfirmasi_ke_blokir'])}
{srow('DoS terkonfirmasi → ESP32 pulih', w['konfirmasi_ke_pulih'])}
{srow('Lama blokir efektif', w['lama_blokir'])}
</tbody></table>
<p class="note">"Awal serangan uji" diambil dari event LABEL_CHANGED (label dos) yang ditulis dos_attack.py, sehingga hanya tersedia untuk run uji. Ukuran lain dihitung per case_id dari events.jsonl.</p>

<h2>Daftar insiden</h2>
<table><thead><tr><th>Case</th><th>Terkonfirmasi</th><th>Sumber</th><th class=n>Anomali→konf.</th><th class=n>→Telegram</th><th class=n>→Blokir</th><th class=n>Lama blokir</th><th class=n>Perpanj.</th><th class=n>→Pulih</th><th>MITRE</th><th>Alasan (XAI)</th></tr></thead>
<tbody>{inc_rows}</tbody></table>

{'<h2>Run uji DoS</h2><table><thead><tr><th>Run</th><th>Skenario</th><th>Mulai</th><th>Selesai</th><th class=n>Deteksi (s)</th><th class=n>Blokir (s)</th></tr></thead><tbody>' + run_rows + '</tbody></table>' if run_rows else ''}

<div class="two"><div>
<h2>Ketersediaan telemetri</h2>
<table><tbody>
<tr><td>Sampel telemetri</td><td class=n>{t['sampel']}</td></tr>
<tr><td>Laju (sampel/detik)</td><td class=n>{_fmt_s(t['laju_per_detik'])}</td></tr>
<tr><td>Cakupan waktu (%)</td><td class=n>{_fmt_s(t['cakupan_persen'])}</td></tr>
<tr><td>Jeda &gt; 10 detik</td><td class=n>{t['jeda_lebih_10s']}</td></tr>
<tr><td>Jeda terpanjang (s)</td><td class=n>{_fmt_s(t['jeda_terpanjang_s'])}</td></tr>
<tr><td>Sampel label normal, ML (RF &amp; XGB) menebak DoS</td><td class=n>{t['ml_dos_pada_label_normal']} / {t['sampel_label_normal']}</td></tr>
<tr><td>Tingkat salah tebak per sampel (%)</td><td class=n>{_fmt_s(t['fpr_sampel_ml_persen'])}</td></tr>
</tbody></table>
<h2>Distribusi state IDS</h2>
<table><thead><tr><th>State</th><th class=n>Sampel</th><th class=n>%</th></tr></thead><tbody>{state_rows or '<tr><td colspan=3 class=empty>–</td></tr>'}</tbody></table>
</div><div>
<h2>Jumlah event</h2>
<table><thead><tr><th>Event</th><th class=n>Jumlah</th></tr></thead><tbody>{ev_rows or '<tr><td colspan=2 class=empty>–</td></tr>'}</tbody></table>
</div></div>

<h2>Pemetaan ancaman &amp; respons</h2>
<table><thead><tr><th>Kerangka</th><th>ID</th><th>Teknik</th><th>Taktik</th><th>Di GARDA</th></tr></thead><tbody>{mitre_rows}</tbody></table>

<h2>Catatan metodologi</h2>
<p class="note">Semua waktu berasal dari jam Raspberry Pi (timestamp_unix pada events.jsonl dan telemetry.jsonl), ditampilkan dalam {escape(TZ_NAME)} (UTC{TZ_OFFSET_HOURS:+d}). Waktu alert di Wazuh tidak dipakai karena jam VM Wazuh bisa tertinggal saat laptop tidur.
"Episode anomali ML" = case_id yang pernah mendapat ANOMALY_DETECTED. "Disaring lapisan stateful" = episode yang tidak berlanjut ke DOS_CONFIRMED.
"Tingkat salah tebak per sampel" hanya menghitung sampel berlabel normal tanpa blokir aktif; nilai ini adalah perilaku model, bukan alarm sistem.
Kategori dalam paket: {escape(sel or '–')}. Integritas file: lihat SHA256SUMS.txt.</p>

<footer><span>GARDA-IoT laporan v{VERSION} · dibuat otomatis dari log Raspberry Pi</span><span class="mono">{escape(meta.get('paket',''))}</span></footer>
</div></body></html>"""


# ---------------------------------------------------------------------------
# Membangun paket ZIP
# ---------------------------------------------------------------------------


class ExportError(Exception):
    pass


def _csv_bytes_writer():
    buf = io.StringIO()
    buf.write("\ufeff")                       # BOM: Excel membaca UTF-8 dengan benar
    return buf, csv.writer(buf, lineterminator="\r\n")


class _HashingWriter:
    """Tulis satu file ke folder kerja sambil menghitung SHA-256 dan ukuran.
    (ZIP hanya boleh punya satu handle tulis, jadi file disusun dulu di disk.)"""

    def __init__(self, stage: str, arcname: str):
        self.arcname = arcname
        self.path = os.path.join(stage, arcname)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fh = open(self.path, "wb")
        self.sha = hashlib.sha256()
        self.size = 0
        self.rows = 0

    def write(self, data: bytes):
        self.fh.write(data)
        self.sha.update(data)
        self.size += len(data)

    def close(self):
        self.fh.close()


def _write_csv_stream(w: _HashingWriter, header: list[str], rows: Iterable[list[Any]]):
    buf, cw = _csv_bytes_writer()
    cw.writerow(header)
    for row in rows:
        cw.writerow(row)
        w.rows += 1
        if buf.tell() > 262144:
            w.write(buf.getvalue().encode("utf-8"))
            buf.seek(0)
            buf.truncate(0)
    w.write(buf.getvalue().encode("utf-8"))


def build_export(t0: float, t1: float, cats: list[str], fmts: list[str], split: str,
                 tel_res: str, out_path: str, label: str = "") -> dict[str, Any]:
    if t1 <= t0:
        raise ExportError("waktu akhir harus setelah waktu awal")
    if (t1 - t0) > MAX_DAYS * 86400:
        raise ExportError(f"rentang maksimal {MAX_DAYS} hari")
    cats = [c for c in CATEGORIES if c in cats]
    fmts = [f for f in ("csv", "jsonl", "html") if f in fmts]
    if not fmts:
        raise ExportError("pilih minimal satu format")
    if not cats and fmts != ["html"]:
        raise ExportError("pilih minimal satu kategori")
    if split not in SPLITS:
        raise ExportError("pecahan tidak dikenal")
    if tel_res not in TEL_RES:
        raise ExportError("resolusi telemetri tidak dikenal")
    parts = split_range(t0, t1, split)
    created = fmt_local(time.time())
    root = f"GARDA_{local_dt(t0).strftime('%Y%m%d-%H%M')}_{local_dt(t1).strftime('%Y%m%d-%H%M')}"
    manifest_files: list[dict[str, Any]] = []
    overall = Summary(t0, t1)
    part_summaries = []
    stage = tempfile.mkdtemp(prefix="garda_stage_", dir=os.path.dirname(out_path) or TMP_DIR)
    try:
        _build_files(stage, root, parts, cats, fmts, split, tel_res, created, label,
                     manifest_files, overall, part_summaries)
        overall_res = overall.result()
        manifest = {
            "producer": "garda-iot", "tool": "garda_reports", "version": VERSION,
            "dibuat": created, "dibuat_unix": round(time.time(), 3), "zona": TZ_NAME,
            "rentang": {"dari": fmt_local(t0), "sampai": fmt_local(t1), "dari_unix": t0, "sampai_unix": t1},
            "pecah": split, "bagian": len(parts), "kategori": cats, "format": fmts,
            "telemetri_resolusi": tel_res, "sumber_waktu": "jam Raspberry Pi (timestamp_unix)",
            "sumber": {"events": file_bounds(EVENTS_BASE)["files"],
                       "telemetry": file_bounds(TELEMETRY_BASE)["files"],
                       "dataset": os.path.basename(CSV_FILE)},
            "file": [{k: m[k] for k in ("path", "rows", "bytes", "sha256")} for m in manifest_files],
            "ringkasan": overall_res["kpi"],
        }
        mbytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
        sums = "".join(f"{m['sha256']}  {m['path'][len(root) + 1:]}\n" for m in manifest_files)
        sums += f"{hashlib.sha256(mbytes).hexdigest()}  manifest.json\n"
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6,
                             allowZip64=True) as zf:
            for m in manifest_files:
                zf.write(os.path.join(stage, m["path"]), m["path"])
            zf.writestr(f"{root}/manifest.json", mbytes)
            zf.writestr(f"{root}/SHA256SUMS.txt", sums)
    finally:
        import shutil
        shutil.rmtree(stage, ignore_errors=True)
    return {"root": root, "parts": len(parts), "files": len(manifest_files) + 2, "kpi": overall_res["kpi"]}


def _build_files(stage, root, parts, cats, fmts, split, tel_res, created, label,
                 manifest_files, overall, part_summaries):
    t0, t1 = parts[0][0], parts[-1][1]
    if True:
        for a, b in parts:
            pdir = f"{root}/{part_name(a, b)}/" if len(parts) > 1 else f"{root}/"
            summ = Summary(a, b)
            ev_writers: dict[tuple[str, str], tuple[_HashingWriter, Any, Any]] = {}

            def ev_writer(cat: str, fmt: str):
                key = (cat, fmt)
                if key not in ev_writers:
                    w = _HashingWriter(stage, f"{pdir}{cat}.{ 'csv' if fmt == 'csv' else 'jsonl'}")
                    if fmt == "csv":
                        buf, cw = _csv_bytes_writer()
                        cw.writerow(EVENT_COLUMNS[cat] + ["detail_json"])
                        ev_writers[key] = (w, buf, cw)
                    else:
                        ev_writers[key] = (w, None, None)
                return ev_writers[key]

            # --- event (satu kali baca untuk semua kategori + ringkasan) ---
            for ts, line in iter_lines(EVENTS_BASE, a, b, "json"):
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                summ.add_event(ts, e)
                overall.add_event(ts, e)
                cat = event_category(e)
                if cat not in cats:
                    continue
                if "csv" in fmts:
                    w, buf, cw = ev_writer(cat, "csv")
                    cw.writerow(event_row(e, EVENT_COLUMNS[cat]))
                    w.rows += 1
                    if buf.tell() > 262144:
                        w.write(buf.getvalue().encode("utf-8"))
                        buf.seek(0)
                        buf.truncate(0)
                if "jsonl" in fmts:
                    w, _, _ = ev_writer(cat, "jsonl")
                    w.write(line + b"\n")
                    w.rows += 1
            # Kategori yang dipilih tetap punya file (berisi header) walau kosong.
            for cat in cats:
                if CATEGORIES[cat]["source"] != "events":
                    continue
                for fmt in ("csv", "jsonl"):
                    if fmt in fmts:
                        ev_writer(cat, fmt)
            for (cat, fmt), (w, buf, cw) in ev_writers.items():
                if buf is not None:
                    w.write(buf.getvalue().encode("utf-8"))
                w.close()
                manifest_files.append({"path": f"{pdir}{cat}.{'csv' if fmt == 'csv' else 'jsonl'}",
                                       "rows": w.rows, "bytes": w.size, "sha256": w.sha.hexdigest()})

            # --- telemetri ---
            want_tel = "telemetri" in cats
            tel_w = {}
            agg = TelemetryAggregator(TEL_RES[tel_res]) if TEL_RES[tel_res] else None
            if want_tel and "csv" in fmts:
                name = "telemetri.csv" if not agg else f"telemetri_{tel_res}.csv"
                tel_w["csv"] = _HashingWriter(stage, pdir + name)
                tel_w["csv_buf"], tel_w["csv_cw"] = _csv_bytes_writer()
                tel_w["csv_cw"].writerow(TELEMETRY_AGG_COLUMNS if agg else TELEMETRY_COLUMNS)
                tel_w["csv_name"] = name
            if want_tel and "jsonl" in fmts:
                tel_w["jsonl"] = _HashingWriter(stage, pdir + "telemetri.jsonl")

            def flush_csv():
                w, buf = tel_w["csv"], tel_w["csv_buf"]
                w.write(buf.getvalue().encode("utf-8"))
                buf.seek(0)
                buf.truncate(0)

            for ts, line in iter_lines(TELEMETRY_BASE, a, b, "json"):
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                summ.add_telemetry(ts, r)
                overall.add_telemetry(ts, r)
                if not want_tel:
                    continue
                if "csv" in tel_w:
                    if agg:
                        row = agg.add(ts, r)
                        if row:
                            tel_w["csv_cw"].writerow(row)
                            tel_w["csv"].rows += 1
                    else:
                        tel_w["csv_cw"].writerow(telemetry_row(r))
                        tel_w["csv"].rows += 1
                    if tel_w["csv_buf"].tell() > 262144:
                        flush_csv()
                if "jsonl" in tel_w:
                    tel_w["jsonl"].write(line + b"\n")
                    tel_w["jsonl"].rows += 1
            if "csv" in tel_w:
                if agg:
                    row = agg.flush()
                    if row:
                        tel_w["csv_cw"].writerow(row)
                        tel_w["csv"].rows += 1
                flush_csv()
                tel_w["csv"].close()
                manifest_files.append({"path": pdir + tel_w["csv_name"], "rows": tel_w["csv"].rows,
                                       "bytes": tel_w["csv"].size, "sha256": tel_w["csv"].sha.hexdigest()})
            if "jsonl" in tel_w:
                tel_w["jsonl"].close()
                manifest_files.append({"path": pdir + "telemetri.jsonl", "rows": tel_w["jsonl"].rows,
                                       "bytes": tel_w["jsonl"].size, "sha256": tel_w["jsonl"].sha.hexdigest()})

            # --- dataset ML (CSV apa adanya) ---
            if "dataset" in cats and ("csv" in fmts or "jsonl" in fmts):
                w = _HashingWriter(stage, pdir + "dataset_ml.csv")
                header = b""
                try:
                    with open(CSV_FILE, "rb") as f:
                        header = f.readline().rstrip(b"\r\n")
                except OSError:
                    pass
                w.write(header + b"\n" if header else b"")
                for ts, line in iter_lines(CSV_FILE, a, b, "csv"):
                    w.write(line + b"\n")
                    w.rows += 1
                w.close()
                manifest_files.append({"path": pdir + "dataset_ml.csv", "rows": w.rows, "bytes": w.size,
                                       "sha256": w.sha.hexdigest()})

            # --- ringkasan per bagian ---
            res = summ.result()
            part_summaries.append({"bagian": part_name(a, b), "dari": fmt_local(a), "sampai": fmt_local(b),
                                   "kpi": res["kpi"], "telemetri_sampel": res["telemetri"]["sampel"]})
            meta = {"dibuat": created, "paket": label or root, "kategori": cats}
            for name, data in (("ringkasan.json", json.dumps(res, ensure_ascii=False, indent=2).encode("utf-8")),
                               *((("laporan.html", render_report_html(res, meta).encode("utf-8")),)
                                 if "html" in fmts else ())):
                w = _HashingWriter(stage, pdir + name)
                w.write(data)
                w.close()
                manifest_files.append({"path": pdir + name, "rows": None, "bytes": w.size,
                                       "sha256": w.sha.hexdigest()})

        # --- ringkasan seluruh rentang bila dipecah ---
        overall_res = overall.result()
        if len(parts) > 1:
            meta = {"dibuat": created, "paket": label or root, "kategori": cats}
            files = [("RINGKASAN_SELURUH_PERIODE.json",
                      json.dumps(overall_res, ensure_ascii=False, indent=2).encode("utf-8"))]
            if "html" in fmts:
                files.append(("LAPORAN_SELURUH_PERIODE.html", render_report_html(overall_res, meta).encode("utf-8")))
            buf, cw = _csv_bytes_writer()
            cw.writerow(["bagian", "dari", "sampai", "dos_terkonfirmasi", "episode_anomali", "auto_block",
                         "telegram_terkirim", "telegram_gagal", "ditahan", "sampel_telemetri"])
            for s in part_summaries:
                kk = s["kpi"]
                cw.writerow([s["bagian"], s["dari"], s["sampai"], kk["insiden_dos_terkonfirmasi"],
                             kk["episode_anomali_ml"], kk["auto_block"], kk["telegram_alert_terkirim"],
                             kk["telegram_alert_gagal"], kk["konfirmasi_ditahan_gerbang_trafik"],
                             s["telemetri_sampel"]])
            files.append(("RINGKASAN_PER_BAGIAN.csv", buf.getvalue().encode("utf-8")))
            for name, data in files:
                w = _HashingWriter(stage, f"{root}/{name}")
                w.write(data)
                w.close()
                manifest_files.append({"path": f"{root}/{name}", "rows": None, "bytes": w.size,
                                       "sha256": w.sha.hexdigest()})

        readme = README_TEXT.format(
            dari=fmt_local(t0), sampai=fmt_local(t1), zona=TZ_NAME, dibuat=created,
            bagian=len(parts), pecah=SPLITS[split]["label"],
            kategori=", ".join(CATEGORIES[c]["label"] for c in cats) or "-",
            format=", ".join(fmts), tel=tel_res).encode("utf-8")
        w = _HashingWriter(stage, f"{root}/BACA_SAYA.txt")
        w.write(readme)
        w.close()
        manifest_files.append({"path": f"{root}/BACA_SAYA.txt", "rows": None, "bytes": w.size,
                               "sha256": w.sha.hexdigest()})


README_TEXT = """GARDA-IoT · paket laporan & log
================================

Periode   : {dari} s.d. {sampai} {zona}
Dibuat    : {dibuat} {zona}
Dipecah   : {pecah} ({bagian} bagian)
Kategori  : {kategori}
Format    : {format}   (telemetri: {tel})

Isi tiap folder bagian
----------------------
laporan.html      Laporan siap baca/cetak (buka di browser, Ctrl+P -> Simpan sebagai PDF).
ringkasan.json    Angka yang sama dengan laporan, untuk diolah ulang.
<kategori>.csv    Tabel untuk Excel/pandas. Field yang tidak punya kolom sendiri
                  ada di kolom detail_json (tidak ada data yang dibuang).
<kategori>.jsonl  Baris asli dari Raspberry Pi, apa adanya (bisa di-ingest ulang ke SIEM/Wazuh).
telemetri_10s/60s Telemetri yang diringkas per jendela waktu (rata-rata, maksimum, hitungan).
dataset_ml.csv    Baris dataset_realtime_log.csv di rentang ini (format latih model).

Integritas
----------
SHA256SUMS.txt berisi hash SHA-256 setiap file. Cek di Linux/macOS:
    sha256sum -c SHA256SUMS.txt
Windows PowerShell:
    Get-FileHash .\\<file> -Algorithm SHA256

Catatan waktu
-------------
Semua waktu berasal dari jam Raspberry Pi. Kolom waktu_lokal = {zona};
timestamp_unix = detik sejak 1970 (UTC). Waktu di Wazuh bisa berbeda bila jam VM tertinggal.
"""

# ---------------------------------------------------------------------------
# Pratinjau cepat (jumlah event per kategori, perkiraan telemetri)
# ---------------------------------------------------------------------------


def preview(t0: float, t1: float, split: str) -> dict[str, Any]:
    counts: Counter = Counter()
    n_ev = 0
    for ts, line in iter_lines(EVENTS_BASE, t0, t1, "json"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        counts[event_category(e)] += 1
        n_ev += 1
    eb, tb = file_bounds(EVENTS_BASE), file_bounds(TELEMETRY_BASE)
    # Perkiraan telemetri dari 10 menit terakhir (tanpa membaca seluruh file).
    rate, avg_line = None, 900.0
    if tb["last"]:
        n = size = 0
        for _, line in iter_lines(TELEMETRY_BASE, tb["last"] - 600, tb["last"] + 1, "json"):
            n += 1
            size += len(line) + 1
        if n:
            span = min(600.0, tb["last"] - (tb["first"] or tb["last"] - 600)) or 600.0
            rate, avg_line = n / span, size / n
    lo, hi = max(t0, tb["first"] or t0), min(t1, tb["last"] or t1)
    tel_est = int(rate * max(0.0, hi - lo)) if rate else 0
    starts = [x for x in (eb["first"], tb["first"]) if x]
    return {
        "dari": fmt_local(t0), "sampai": fmt_local(t1), "bagian": len(split_range(t0, t1, split)),
        "event_per_kategori": {c: counts.get(c, 0) for c in CATEGORIES if CATEGORIES[c]["source"] == "events"},
        "event_total": n_ev,
        "telemetri_perkiraan": tel_est,
        "telemetri_bytes_perkiraan": int(tel_est * avg_line),
        "dataset_perkiraan": tel_est if file_bounds(CSV_FILE, "csv")["bytes"] else 0,
        "data_mulai": fmt_local(min(starts)) if starts else None,
    }


def info() -> dict[str, Any]:
    ev, tel, ds = file_bounds(EVENTS_BASE), file_bounds(TELEMETRY_BASE), file_bounds(CSV_FILE, "csv")

    def pack(b):
        return {"file": b["files"], "bytes": b["bytes"], "mulai": fmt_local(b["first"]),
                "akhir": fmt_local(b["last"]), "mulai_unix": b["first"], "akhir_unix": b["last"]}

    try:
        st = os.statvfs(TMP_DIR)
        free = st.f_bavail * st.f_frsize
    except OSError:
        free = None
    return {
        "versi": VERSION, "zona": TZ_NAME, "utc_offset": TZ_OFFSET_HOURS,
        "sekarang": fmt_local(time.time()), "sekarang_unix": time.time(),
        "sumber": {"events": pack(ev), "telemetri": pack(tel), "dataset": pack(ds)},
        "kategori": [{"id": k, **v} for k, v in CATEGORIES.items()],
        "preset": [{"id": k, **v} for k, v in PRESETS.items()],
        "pecah": [{"id": k, **v} for k, v in SPLITS.items()],
        "maks_hari": MAX_DAYS, "ruang_tmp_bytes": free,
    }


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


def tailscale_ip() -> str | None:
    """IPv4 Tailscale Pi (untuk pesan akses ditolak); None bila tidak ada."""
    try:
        import subprocess
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", "tailscale0"], capture_output=True,
                             text=True, timeout=3).stdout
        m = re.search(r"inet ([0-9.]+)/", out)
        return m.group(1) if m else None
    except (OSError, subprocess.SubprocessError):
        return None


def create_app():
    from flask import Flask, Response, jsonify, request, send_file

    app = Flask(__name__)
    busy = threading.Lock()

    def allowed() -> bool:
        if any(request.headers.get(h) for h in PROXY_HEADERS):
            return False
        host = (request.host or "").lower()
        if any(x in host for x in ("ngrok", "trycloudflare", "loca.lt")):
            return False
        try:
            ip = ipaddress.ip_address(request.remote_addr or "")
        except ValueError:
            return False
        return any(ip in n for n in ALLOWED_NETS)

    @app.get("/healthz")
    def healthz():
        return "ok\n", 200, {"Content-Type": "text/plain"}

    @app.before_request
    def _guard():
        if request.path == "/healthz":
            return None
        if not allowed():
            ts_ip = tailscale_ip() or "<IP Tailscale Pi>"
            msg = ("Halaman Laporan & Log hanya bisa dibuka lewat Tailscale. Nyalakan Tailscale "
                   "di perangkat ini, lalu buka http://%s:%d/" % (ts_ip, PORT))
            if request.path == "/":
                return ("<!doctype html><meta charset=utf-8><title>GARDA</title>"
                        "<body style='background:#0a0d13;color:#dbe4f0;font:15px system-ui;padding:40px'>"
                        "<h2>Akses ditolak</h2><p>%s</p></body>" % msg, 403,
                        {"Content-Type": "text/html; charset=utf-8"})
            return jsonify({"error": msg}), 403
        return None

    @app.after_request
    def _headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def _range_from_args():
        a = request.args
        now = time.time()
        preset = a.get("preset", "")
        if preset and preset != "custom":
            if preset not in PRESETS:
                raise ExportError("preset tidak dikenal")
            try:
                t1 = float(a.get("end_unix") or now)
            except ValueError as exc:
                raise ExportError("end_unix tidak valid") from exc
            if not math.isfinite(t1) or abs(t1 - now) > 400 * 86400:
                raise ExportError("end_unix tidak valid")
            return t1 - PRESETS[preset]["seconds"], t1
        try:
            return parse_local(a.get("from", "")), parse_local(a.get("to", ""))
        except ValueError as exc:
            raise ExportError(str(exc)) from exc

    @app.get("/")
    def page():
        return send_file(os.path.join(HERE, "garda_reports.html"), mimetype="text/html")

    @app.get("/api/info")
    def api_info():
        return jsonify(info())

    @app.get("/api/preview")
    def api_preview():
        try:
            t0, t1 = _range_from_args()
            if t1 <= t0:
                raise ExportError("waktu akhir harus setelah waktu awal")
            if (t1 - t0) > MAX_DAYS * 86400:
                raise ExportError(f"rentang maksimal {MAX_DAYS} hari")
            return jsonify(preview(t0, t1, request.args.get("split", "none")))
        except (ExportError, ValueError, KeyError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.get("/api/export")
    def api_export():
        try:
            t0, t1 = _range_from_args()
        except ExportError as exc:
            return jsonify({"error": str(exc)}), 400
        cats = [c for c in request.args.get("cats", "").split(",") if c]
        fmts = [f for f in request.args.get("fmt", "csv,html").split(",") if f]
        split = request.args.get("split", "none")
        tel_res = request.args.get("tel", "raw")
        label = re.sub(r"[^A-Za-z0-9 _.\-]", "", request.args.get("label", ""))[:60]
        if not busy.acquire(blocking=False):
            return jsonify({"error": "masih menyiapkan paket lain, coba lagi sebentar"}), 409
        try:
            st = os.statvfs(TMP_DIR)
            if st.f_bavail * st.f_frsize < MIN_FREE_BYTES:
                busy.release()
                return jsonify({"error": "ruang disk Pi hampir penuh; unduhan ditolak agar log tetap tertulis"}), 507
        except OSError:
            pass
        fd, path = tempfile.mkstemp(prefix="garda_export_", suffix=".zip", dir=TMP_DIR)
        os.close(fd)
        try:
            t_start = time.time()
            res = build_export(t0, t1, cats, fmts, split, tel_res, path, label)
            took = time.time() - t_start
        except ExportError as exc:
            busy.release()
            os.unlink(path)
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:     # noqa: BLE001 - kirim pesan, jangan crash
            busy.release()
            try:
                os.unlink(path)
            except OSError:
                pass
            return jsonify({"error": f"gagal menyiapkan paket: {exc}"}), 500
        busy.release()
        size = os.path.getsize(path)
        f = open(path, "rb")
        os.unlink(path)              # file tetap terbaca lewat handle yang terbuka (Linux)

        def gen():
            try:
                while True:
                    chunk = f.read(262144)
                    if not chunk:
                        break
                    yield chunk
            finally:
                f.close()

        resp = Response(gen(), mimetype="application/zip")
        resp.headers["Content-Disposition"] = f'attachment; filename="{res["root"]}.zip"'
        resp.headers["Content-Length"] = str(size)
        resp.headers["X-Garda-Parts"] = str(res["parts"])
        resp.headers["X-Garda-Seconds"] = f"{took:.1f}"
        return resp

    return app


def _cleanup_stale() -> None:
    """Hapus sisa file sementara dari ekspor yang terputus (mis. listrik mati)."""
    try:
        names = os.listdir(TMP_DIR)
    except OSError:
        return
    for n in names:
        if n.startswith(("garda_stage_", "garda_export_")):
            p = os.path.join(TMP_DIR, n)
            try:
                if time.time() - os.path.getmtime(p) > 3600:
                    shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)
            except OSError:
                pass


def main():
    _cleanup_stale()
    app = create_app()
    print(f"[GARDA] layanan laporan v{VERSION} di port {PORT} · log {LOG_DIR}", flush=True)
    try:
        from waitress import serve
        serve(app, host="0.0.0.0", port=PORT, threads=4, channel_timeout=900,
              clear_untrusted_proxy_headers=False)  # biar header proxy terlihat & ditolak
    except ImportError:
        app.run(host="0.0.0.0", port=PORT, debug=False, use_reloader=False, threaded=True)


if __name__ == "__main__":
    sys.exit(main())
