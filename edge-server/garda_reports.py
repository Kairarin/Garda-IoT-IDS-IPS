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
    HTML gaya editorial + PDF A4 (Chromium headless, bila ada),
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
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
from typing import Any, Iterable, Iterator

VERSION = "1.1"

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
# PDF A4 laporan utama dibuat dengan Chromium headless (tanpa jaringan). 0 = matikan.
PDF_ENABLED = cfg("GARDA_REPORTS_PDF", True)
CHROMIUM = cfg("GARDA_REPORTS_CHROMIUM", "")
PDF_TIMEOUT = cfg("GARDA_REPORTS_PDF_TIMEOUT", 120)
# Laporan HTML memuat font Fraunces/Inter/Roboto Mono dari Google Fonts bila dibuka online.
WEBFONTS = cfg("GARDA_REPORTS_WEBFONTS", True)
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


ACT_STEPS = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400]


def activity_step(span: float) -> int:
    """Lebar ember strip aktivitas laporan: kelipatan rapi, paling banyak 120 ember."""
    for s in ACT_STEPS:
        if span / s <= 120:
            return s
    return int(math.ceil(span / 120 / 86400.0)) * 86400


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
        # strip aktivitas laporan: ember waktu berukuran rapi, maksimal 120 ember
        self.act_step = activity_step(max(t1 - t0, 1.0))
        nb = max(1, int(math.ceil((t1 - t0) / self.act_step)))
        self.act_n, self.act_atk, self.act_blk, self.act_ml = [0] * nb, [0] * nb, [0] * nb, [0] * nb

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
        i = int((ts - self.t0) // self.act_step)
        if 0 <= i < len(self.act_n):
            self.act_n[i] += 1
            self.act_atk[i] += st in ATTACK_STATES
            self.act_blk[i] += r.get("block_active") in (True, "true")
            self.act_ml[i] += ml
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
            "aktivitas": {"ember_detik": self.act_step, "mulai_unix": self.t0, "n": self.act_n,
                          "serangan": self.act_atk, "blokir": self.act_blk, "ml_dos": self.act_ml},
            "insiden": [{
                "case_id": c["case_id"], "src_ip": c["src_ip"] or "unknown",
                "terkonfirmasi": fmt_local(c["confirmed"]), "terkonfirmasi_unix": c["confirmed"],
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
                "selesai": fmt_local(r["end"]), "mulai_unix": r["start"], "selesai_unix": r["end"],
                "deteksi_s": _r(d(r["start"], r["confirm"])),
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


R3 = {"bg": "#f5f0e6", "card": "#ece5d6", "line": "#d8cfbd", "ink": "#1d2b24", "ink2": "#4a564f",
      "ink3": "#5f6a63", "acc": "#c2452d", "block": "#2f6b55", "ok": "#d9d0bd", "gap": "#ebe4d6",
      "gapline": "#cfc5b1", "page": "#e7dfcf"}
R3_STATES = [("NORMAL", "normal", "#6f9a7f"), ("UNDER MONITORING", "dipantau", "#d79a52"),
             ("SUSPICIOUS", "mencurigakan", "#e6c05a"), ("DOS ATTACK IN PROGRESS", "DoS berlangsung", "#c2452d"),
             ("RECOVERY MONITORING", "pemulihan", "#5b84b1"), ("CONFIRMED DOS ATTACK", "DoS terkonfirmasi", "#8c2c1b")]
R3_OTHER_STATE = "#a9a08c"
# Font: Fraunces/Inter/Roboto Mono bila tersedia (Google Fonts saat dibuka online); PDF di Pi
# memakai font sistem Pi (Linux Libertine O, Noto Sans, Noto Sans Mono) tanpa akses internet.
R3_SERIF = '"Fraunces", "Linux Libertine O", Georgia, "Times New Roman", serif'
R3_SANS = '"Inter", "Noto Sans", "Segoe UI", system-ui, Arial, sans-serif'
R3_MONO = '"Roboto Mono", "Noto Sans Mono", "DejaVu Sans Mono", Consolas, monospace'
R3_FONTS_URL = ("https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,400;9..144,600"
                "&family=Inter:wght@400;500;600&family=Roboto+Mono:wght@400;500;600&display=swap")
BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]
# (judul, kunci waktu_detik, sumber nilai per titik, field)
R3_METRICS = [("Serangan uji → DoS terkonfirmasi", "awal_serangan_ke_konfirmasi", "run_uji", "deteksi_s"),
              ("Serangan uji → auto block", "awal_serangan_ke_blokir", "run_uji", "blokir_s"),
              ("Anomali pertama → DoS terkonfirmasi", "anomali_ke_konfirmasi", "insiden", "anomali_ke_konfirmasi_s"),
              ("DoS terkonfirmasi → Telegram", "konfirmasi_ke_telegram", "insiden", "telegram_s"),
              ("DoS terkonfirmasi → auto block", "konfirmasi_ke_blokir", "insiden", "blokir_s"),
              ("DoS terkonfirmasi → ESP32 pulih", "konfirmasi_ke_pulih", "insiden", "pulih_s"),
              ("Lama blokir efektif", "lama_blokir", "insiden", "lama_blokir_s")]
R3_MAX_ROWS = 300            # baris insiden di laporan; daftar lengkap ada di CSV/JSON
R3_W = 666                   # lebar isi halaman (A4 210 mm - 2 x 17 mm) dalam px CSS
JENIS_LAPORAN = [(3600, "LAPORAN RESPONS INSIDEN"), (3 * 3600, "LAPORAN RESPONS INSIDEN"),
                 (6 * 3600, "LAPORAN RESPONS INSIDEN"), (8 * 3600, "LAPORAN SHIFT"),
                 (12 * 3600, "LAPORAN SHIFT 12 JAM"), (86400, "LAPORAN HARIAN"), (7 * 86400, "LAPORAN MINGGUAN"),
                 (14 * 86400, "LAPORAN DUA MINGGUAN"), (30 * 86400, "LAPORAN BULANAN")]
_SATUAN = ["nol", "satu", "dua", "tiga", "empat", "lima", "enam", "tujuh", "delapan", "sembilan"]


def _id_num(x: Any, d: int = 1) -> str:
    """Angka gaya Indonesia (12.345,6); '–' bila kosong."""
    if x is None or x == "":
        return "–"
    try:
        v = float(x)
    except (TypeError, ValueError):
        return escape(str(x))
    if not math.isfinite(v):
        return "–"
    return f"{v:,.{d}f}".replace(",", "\x00").replace(".", ",").replace("\x00", ".")


def _sec(v: Any) -> str:
    if v is None or v == "":
        return "–"
    return _id_num(v, 0 if abs(float(v)) >= 100 else 1)


def _pct_txt(v: float) -> str:
    return "&lt;0,1" if 0 < v < 0.05 else _id_num(v, 1)


def _kata(n: int) -> str:
    if n < 10:
        return _SATUAN[n]
    if n == 10:
        return "sepuluh"
    if n == 11:
        return "sebelas"
    if n < 20:
        return _SATUAN[n - 10] + " belas"
    if n < 100:
        return _SATUAN[n // 10] + " puluh" + (" " + _SATUAN[n % 10] if n % 10 else "")
    return str(n)


def durasi_kata(span: float) -> str:
    """'Dua puluh empat jam', 'Tujuh hari', '2,5 jam' untuk judul laporan."""
    days, hours, mins = round(span / 86400), round(span / 3600), round(span / 60)
    if days >= 2 and abs(span - days * 86400) < 60 and days < 100:
        s = _kata(days) + " hari"
    elif hours >= 1 and abs(span - hours * 3600) < 60 and hours < 100:
        s = _kata(hours) + " jam"
    elif span >= 3600:
        s = _id_num(span / 3600, 1) + " jam"
    else:
        s = (_kata(mins) if 0 < mins < 100 else str(mins)) + " menit"
    return s[:1].upper() + s[1:]


def jenis_laporan(span: float) -> str:
    for sec, name in JENIS_LAPORAN:
        if abs(span - sec) < 60:
            return name
    return "LAPORAN SOC"


def _tgl(ts: float, jam: bool = True) -> str:
    d = local_dt(ts)
    s = f"{d.day} {BULAN[d.month - 1]} {d.year}"
    return s + (d.strftime(" %H:%M") if jam else "")


def periode_teks(t0: float, t1: float) -> str:
    a, b = local_dt(t0), local_dt(t1)
    if a.date() == b.date() or (b - a <= timedelta(days=1) and b.hour == 0 and b.minute == 0 and b.second == 0
                                and a.date() == (b - timedelta(seconds=1)).date()):
        end = b.strftime("%H:%M") if a.date() == b.date() else "24:00"
        return f"{_tgl(t0, False)}, {a.strftime('%H:%M')} – {end} {TZ_NAME}"
    return f"{_tgl(t0)} – {_tgl(t1)} {TZ_NAME}"


def _nice_ceil(v: float) -> float:
    if v <= 0:
        return 1.0
    e = 10 ** math.floor(math.log10(v))
    for m in (1, 2, 2.5, 5, 10):
        if v <= m * e + 1e-9:
            return m * e
    return 10 * e


def _svg_clock(times: list[float], t0: float, t1: float, size: int = 300) -> str:
    th = R3
    cx = cy = size / 2
    r = size / 2 - 22
    out = [f'<svg class="clock" width="{size}" height="{size}" viewBox="0 0 {size} {size}" role="img" '
           f'aria-label="Jam 24 jam: kapan DoS terkonfirmasi">']

    def ang(ts: float) -> float:
        d = local_dt(ts)
        return (d.hour + d.minute / 60 + d.second / 3600) * 15 - 90

    def pt(a: float, rr: float) -> tuple[float, float]:
        return cx + rr * math.cos(math.radians(a)), cy + rr * math.sin(math.radians(a))

    if t1 - t0 < 86400 - 60:              # jendela laporan < 1 hari: tandai jamnya
        a0, a1 = ang(t0), ang(t1)
        if a1 <= a0:
            a1 += 360
        (x0, y0), (x1, y1) = pt(a0, r - 17), pt(a1, r - 17)
        out.append(f'<path d="M{x0:.1f},{y0:.1f} A{r - 17:.1f},{r - 17:.1f} 0 {1 if a1 - a0 > 180 else 0} 1 '
                   f'{x1:.1f},{y1:.1f}" fill="none" stroke="{th["card"]}" stroke-width="30"/>')
    out.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="none" stroke="{th["line"]}"/>')
    out.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r - 34:.1f}" fill="none" stroke="{th["line"]}"/>')
    for hh in range(24):
        (x0, y0), (x1, y1) = pt(hh * 15 - 90, r - 4), pt(hh * 15 - 90, r)
        out.append(f'<line x1="{x0:.1f}" y1="{y0:.1f}" x2="{x1:.1f}" y2="{y1:.1f}" stroke="{th["ink3"]}"/>')
        if hh % 6 == 0:
            xt, yt = pt(hh * 15 - 90, r + 12)
            out.append(f'<text x="{xt:.1f}" y="{yt + 3.5:.1f}" font-family=\'{R3_MONO}\' font-size="10" '
                       f'fill="{th["ink3"]}" text-anchor="middle">{hh:02d}</text>')
    for ts in times:
        (x0, y0), (x1, y1) = pt(ang(ts), r - 32), pt(ang(ts), r - 6)
        out.append(f'<line x1="{x0:.1f}" y1="{y0:.1f}" x2="{x1:.1f}" y2="{y1:.1f}" stroke="{th["acc"]}" '
                   f'stroke-width="2.2" stroke-linecap="round" stroke-opacity="0.9"/>')
    n = len(times)
    if not n:
        sub = "tanpa DoS terkonfirmasi"
    elif t1 - t0 <= 86400 + 60:
        a, b = local_dt(min(times)).strftime("%H:%M"), local_dt(max(times)).strftime("%H:%M")
        sub = f"serangan · {a}" if a == b else f"serangan · {a}–{b}"
    else:
        busiest = Counter(local_dt(t).hour for t in times).most_common(1)[0][0]
        sub = f"serangan · ramai {busiest:02d}:00–{(busiest + 1) % 24:02d}:00"
    big = 40 if n < 1000 else 32
    out.append(f'<text x="{cx:.1f}" y="{cy + 8:.1f}" font-family=\'{R3_SERIF}\' font-size="{big}" font-weight="600" '
               f'fill="{th["ink"]}" text-anchor="middle">{_id_num(n, 0)}</text>')
    out.append(f'<text x="{cx:.1f}" y="{cy + 28:.1f}" font-family=\'{R3_SANS}\' font-size="11" fill="{th["ink2"]}" '
               f'text-anchor="middle">{escape(sub)}</text>')
    return "".join(out) + "</svg>"


def _step_label(step: int) -> str:
    if step % 86400 == 0:
        return "per hari" if step == 86400 else f"per {step // 86400} hari"
    if step % 3600 == 0:
        return "per jam" if step == 3600 else f"per {step // 3600} jam"
    return f"per {step // 60} menit"


def _svg_strip(act: dict[str, Any], w: int = R3_W, h: int = 30) -> tuple[str, bool]:
    th = R3
    n = len(act.get("n") or [])
    if not n:
        return "", False
    gap = 1.5 if n <= 100 else 1.0
    cw = (w - gap * (n - 1)) / n
    step, t0 = act["ember_detik"], act["mulai_unix"]
    out = [f'<svg class="strip" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" '
           f'aria-label="Aktivitas {_step_label(step)}">']
    has_gap = False
    for i in range(n):
        if act["serangan"][i]:
            fill, extra = th["acc"], ""
        elif act["blokir"][i]:
            fill, extra = th["block"], ""
        elif act["n"][i]:
            fill, extra = th["ok"], ""
        else:
            has_gap = True
            fill, extra = th["gap"], f' stroke="{th["gapline"]}" stroke-width="0.8"'
        x = i * (cw + gap)
        tip = (f"{fmt_local(t0 + i * step)[:16]} · {act['n'][i]} sampel · serangan {act['serangan'][i]} · "
               f"blokir {act['blokir'][i]} · ML DoS {act['ml_dos'][i]}")
        out.append(f'<rect x="{x:.2f}" y="0" width="{max(cw, 0.5):.2f}" height="{h}" rx="1.5" fill="{fill}"{extra}>'
                   f'<title>{escape(tip)}</title></rect>')
    return "".join(out) + "</svg>", has_gap


def _strip_axis(t0: float, t1: float) -> str:
    span = t1 - t0
    out = []
    for p in (0, 0.25, 0.5, 0.75, 1):
        ts = t0 + span * p
        d = local_dt(ts)
        lab = d.strftime("%H:%M") if span <= 2 * 86400 else f"{d.day} {BULAN[d.month - 1]}"
        tx = "0" if p == 0 else ("-100%" if p == 1 else "-50%")
        out.append(f'<span style="left:{p * 100:.1f}%;transform:translateX({tx})">{escape(lab)}</span>')
    return '<div class="axis">' + "".join(out) + "</div>"


def _state_bar(states: dict[str, int], w: int = R3_W, h: int = 12) -> str:
    total = float(sum(states.values()))
    if total <= 0:
        return '<div class="muted">Tidak ada telemetri pada periode ini.</div>'
    known = {k for k, _, _ in R3_STATES}
    items = [(k, lab, c, states.get(k, 0)) for k, lab, c in R3_STATES if states.get(k, 0)]
    other = sum(v for k, v in states.items() if k not in known)
    if other:
        items.append(("_", "lainnya", R3_OTHER_STATE, other))
    out = [f'<svg class="sbar" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="Distribusi state IDS">'
           f'<clipPath id="sbc"><rect width="{w}" height="{h}" rx="4"/></clipPath><g clip-path="url(#sbc)">']
    x = 0.0
    for _, lab, c, v in items:
        ww = max(2.0, w * v / total)
        out.append(f'<rect x="{x:.1f}" y="0" width="{ww:.1f}" height="{h}" fill="{c}"><title>{escape(lab)}: '
                   f'{v} sampel</title></rect>')
        x += ww
    out.append("</g></svg>")
    leg = "".join(f'<span><i class="dot" style="background:{c}"></i>{escape(lab)} '
                  f'<b class="m">{_pct_txt(100 * v / total)}%</b></span>' for _, lab, c, v in items)
    return "".join(out) + f'<div class="slegend">{leg}</div>'


def _svg_dots(vals: list[float], vmax: float, med: float | None, w: int = 300, h: int = 18) -> str:
    th = R3
    out = [f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" aria-hidden="true">'
           f'<line x1="0" x2="{w}" y1="{h / 2:.1f}" y2="{h / 2:.1f}" stroke="{th["line"]}"/>']
    for v in vals:
        x = 4 + (w - 8) * min(max(v, 0), vmax) / vmax
        out.append(f'<circle cx="{x:.1f}" cy="{h / 2:.1f}" r="3.6" fill="{th["acc"]}" fill-opacity="0.55"/>')
    if med is not None:
        x = 4 + (w - 8) * min(max(med, 0), vmax) / vmax
        out.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="2" y2="{h - 2}" stroke="{th["acc"]}" stroke-width="2"/>')
    return "".join(out) + "</svg>"


def _r3_story(summary: dict[str, Any]) -> tuple[str, str, str]:
    """(kalimat hasil di lead, paragraf 1, paragraf 2) - semua teks sudah di-escape."""
    k, w, t, inc = summary["kpi"], summary["waktu_detik"], summary["telemetri"], summary["insiden"]
    p = summary["periode"]
    n = len(inc)
    blocked = sum(1 for i in inc if i.get("blokir_s") is not None)
    if not n:
        outcome = "Tidak ada serangan DoS yang terkonfirmasi."
    elif blocked == n:
        outcome = ("Satu serangan DoS terkonfirmasi dan diblokir otomatis." if n == 1 else
                   f"Semua {_id_num(n, 0)} serangan DoS yang terkonfirmasi diblokir otomatis.")
    else:
        outcome = f"{_id_num(n, 0)} serangan DoS terkonfirmasi, {_id_num(blocked, 0)} di antaranya diblokir otomatis."

    times = [i["terkonfirmasi_unix"] for i in inc if i.get("terkonfirmasi_unix") is not None]
    span = p["sampai_unix"] - p["dari_unix"]
    if not n:
        p1 = "Tidak ada tanda serangan yang lolos sampai tahap konfirmasi, jadi tidak ada IP yang diblokir."
        if k.get("konfirmasi_ditahan_gerbang_trafik"):
            p1 += (f" {_id_num(k['konfirmasi_ditahan_gerbang_trafik'], 0)} calon konfirmasi ditahan gerbang trafik "
                   "karena tidak ada lalu lintas penyerang yang terukur.")
    else:
        if n == 1 and times:
            p1 = f"Satu serangan terkonfirmasi pukul {local_dt(times[0]).strftime('%H:%M')}"
        elif span <= 36 * 3600 and times:
            p1 = (f"Serangan terkonfirmasi pertama pukul {local_dt(min(times)).strftime('%H:%M')} dan terakhir "
                  f"pukul {local_dt(max(times)).strftime('%H:%M')}")
        else:
            days = len({local_dt(x).date() for x in times}) or 1
            busiest = Counter(local_dt(x).hour for x in times).most_common(1)[0][0] if times else 0
            p1 = (f"Serangan terkonfirmasi muncul pada {_id_num(days, 0)} hari berbeda, paling sering pukul "
                  f"{busiest:02d}:00–{(busiest + 1) % 24:02d}:00")
        ips = Counter(i["src_ip"] for i in inc if i.get("src_ip") and i["src_ip"] != "unknown")
        if len(ips) == 1:
            p1 += f' dari <span class="m">{escape(next(iter(ips)))}</span>'
        elif len(ips) > 1:
            top = ips.most_common(1)[0][0]
            p1 += f' dari {len(ips)} alamat IP (terbanyak <span class="m">{escape(top)}</span>)'
        runs = summary.get("run_uji") or []
        wins = [(r.get("mulai_unix"), r.get("selesai_unix") or p["sampai_unix"]) for r in runs if r.get("mulai_unix")]
        in_run = sum(1 for x in times if any(a <= x <= b for a, b in wins))
        scen = sorted({str(r.get("skenario")) for r in runs if r.get("skenario")})
        scen_txt = ", ".join(f'<span class="m">{escape(s)}</span>' for s in scen[:3])
        if wins and in_run == len(times) and times:
            p1 += " — semuanya terjadi selama run uji" + (f" {scen_txt}" if scen_txt else "")
        elif wins and in_run:
            p1 += f" — {_id_num(in_run, 0)} di antaranya selama run uji" + (f" {scen_txt}" if scen_txt else "")
        p1 += "."

    ep = k.get("episode_anomali_ml") or 0
    if ep and not n:
        p2 = (f"Model ML menandai {_id_num(ep, 0)} episode anomali; lapisan stateful menyaring semuanya "
              "sehingga tidak ada yang menjadi alarm.")
    elif ep:
        p2 = (f"Model ML menandai {_id_num(ep, 0)} episode anomali; lapisan stateful menyaring "
              f"{_id_num(k.get('disaring_lapisan_stateful_persen'), 1)}% di antaranya sehingga "
              f"{_id_num(n, 0)} yang menjadi DoS terkonfirmasi.")
    else:
        p2 = "Model ML tidak menandai episode anomali pada periode ini."
    if w["lama_blokir"]["n"]:
        p2 += f" Blokir rata-rata bertahan {_sec(w['lama_blokir']['mean'])} detik."
    if t.get("cakupan_persen") is not None:
        p2 += f" Telemetri tercatat {_id_num(t['cakupan_persen'], 1)}% dari periode"
        p2 += (f", dengan {_id_num(t['jeda_lebih_10s'], 0)} jeda lebih dari 10 detik." if t.get("jeda_lebih_10s")
               else " tanpa jeda lebih dari 10 detik.")
    return outcome, p1, p2


def _big(value: str, unit: str, desc: str) -> str:
    return (f'<div class="big"><div class="bv">{value}<span class="bu">{escape(unit)}</span></div>'
            f'<div class="bd">{escape(desc)}</div></div>')


def _r3_bigs(summary: dict[str, Any]) -> str:
    k, w, t = summary["kpi"], summary["waktu_detik"], summary["telemetri"]
    if not summary["insiden"]:       # periode tenang: tampilkan kerja penyaringan + kelengkapan data
        filt = k.get("disaring_lapisan_stateful_persen")
        return (_big(_id_num(k.get("episode_anomali_ml") or 0, 0), "episode", "anomali yang ditandai model ML")
                + (_big(_id_num(filt, 0 if float(filt).is_integer() else 1), "persen",
                        "disaring lapisan stateful, tidak menjadi alarm")
                   if filt is not None else _big("–", "", "tidak ada episode untuk disaring"))
                + (_big(_id_num(t["cakupan_persen"], 1), "persen", "periode yang tercatat telemetri")
                   if t.get("cakupan_persen") is not None else _big("–", "", "tidak ada telemetri pada periode ini")))
    out = []
    if w["awal_serangan_ke_konfirmasi"]["n"]:
        out.append(_big(_sec(w["awal_serangan_ke_konfirmasi"]["median"]), "detik",
                        "median dari awal serangan uji sampai DoS terkonfirmasi"))
    elif w["anomali_ke_konfirmasi"]["n"]:
        out.append(_big(_sec(w["anomali_ke_konfirmasi"]["median"]), "detik",
                        "median dari anomali pertama sampai DoS terkonfirmasi"))
    else:
        out.append(_big("–", "", "belum ada DoS terkonfirmasi untuk diukur"))
    if w["awal_serangan_ke_blokir"]["n"]:
        out.append(_big(_sec(w["awal_serangan_ke_blokir"]["median"]), "detik",
                        "median dari awal serangan uji sampai penyerang diblokir nftables"))
    elif w["konfirmasi_ke_blokir"]["n"]:
        out.append(_big(_sec(w["konfirmasi_ke_blokir"]["median"]), "detik",
                        "median dari DoS terkonfirmasi sampai penyerang diblokir nftables"))
    else:
        out.append(_big("–", "", "belum ada blokir otomatis"))
    pct = k.get("telegram_keterkiriman_persen")
    if pct is None:
        out.append(_big("–", "", "belum ada alert Telegram pada periode ini"))
    else:
        out.append(_big(_id_num(pct, 0 if float(pct).is_integer() else 1), "persen",
                        f"alert Telegram terkirim, {k.get('telegram_alert_gagal', 0)} gagal"))
    return "".join(out)


def _r3_metrics(summary: dict[str, Any]) -> str:
    w = summary["waktu_detik"]
    rows = []
    for title, key, src, field in R3_METRICS:
        s = w[key]
        vals = [float(x[field]) for x in summary.get(src) or [] if x.get(field) is not None]
        if vals:
            vmax = _nice_ceil(max(vals))
            strip = (f'<div class="mstrip">{_svg_dots(vals, vmax, s["median"], w=248)}'
                     f'<span class="mn">0–{_id_num(vmax, 0 if vmax >= 10 else 1)} s · n {len(vals)}</span></div>')
        else:
            strip = '<span class="muted small">belum ada data pada periode ini</span>'
        unit = "<small>s</small>" if s["median"] is not None else ""
        rows.append(f'<div class="met"><div>{escape(title)}</div><div class="mv">{_sec(s["median"])}{unit}</div>'
                    f'{strip}</div>')
    return "".join(rows)


def _r3_incidents(summary: dict[str, Any]) -> str:
    inc = summary["insiden"]
    if not inc:
        return '<p class="muted">Tidak ada DoS terkonfirmasi pada periode ini.</p>'
    p = summary["periode"]
    long_span = p["sampai_unix"] - p["dari_unix"] > 86400 + 60
    ids = [str(i["case_id"]) for i in inc]
    pref = os.path.commonprefix(ids)
    pref = pref[:pref.rfind("-") + 1] if "-" in pref else ""
    rows = []
    for i in inc[:R3_MAX_ROWS]:
        cid = str(i["case_id"])
        show = ("…" + cid[len(pref):]) if len(pref) > 6 else cid
        tu = i.get("terkonfirmasi_unix")
        if tu is not None:
            d = local_dt(tu)
            when = d.strftime("%H:%M:%S") if not long_span else f"{d.day} {BULAN[d.month - 1]} {d.strftime('%H:%M')}"
        else:
            when = str(i.get("terkonfirmasi", ""))[11:19]
        xai = str(i.get("alasan_xai") or "")
        short = re.sub(r"(\d)\.(\d)", r"\1,\2", xai.split(" (")[0].replace("packet_rate", "packet rate"))
        short = short if len(short) <= 34 else short[:33] + "…"
        lb = i.get("lama_blokir_s")
        rows.append(f'<tr><td class="m" title="{escape(cid)}">{escape(show)}</td><td class="m">{escape(when)}</td>'
                    f'<td class="m">{escape(str(i.get("src_ip") or ""))}</td><td class="n">{_sec(i.get("telegram_s"))}</td>'
                    f'<td class="n">{_sec(i.get("blokir_s"))}</td>'
                    f'<td class="n">{(_id_num(lb, 0) + " s") if lb is not None else "–"}</td>'
                    f'<td class="n">{escape(str(i.get("diperpanjang") or 0))}</td><td class="n">{_sec(i.get("pulih_s"))}</td>'
                    f'<td class="x" title="{escape(xai)}">{escape(short) or "–"}</td></tr>')
    more = ""
    if len(inc) > R3_MAX_ROWS:
        more = (f'<p class="muted small">… dan {_id_num(len(inc) - R3_MAX_ROWS, 0)} insiden lain. Daftar lengkap ada di '
                f'insiden.csv dan ringkasan.json pada paket yang sama.</p>')
    return ('<table class="inc"><thead><tr><th>Case</th><th>Terkonfirmasi</th><th>Sumber</th><th class="n">→Telegram</th>'
            '<th class="n">→Blokir</th><th class="n">Lama blokir</th><th class="n">Perpanj.</th><th class="n">→Pulih</th>'
            f'<th>Alasan (XAI)</th></tr></thead><tbody>{"".join(rows)}</tbody></table>{more}')


R3_CSS = """
:root{--bg:%(bg)s;--card:%(card)s;--line:%(line)s;--ink:%(ink)s;--ink2:%(ink2)s;--ink3:%(ink3)s;--acc:%(acc)s;
--block:%(block)s;--page:%(page)s;--serif:%(serif)s;--sans:%(sans)s;--mono:%(mono)s}
*{box-sizing:border-box}
html{background:var(--page);-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;color:var(--ink);font:13px/1.5 var(--sans);background:var(--page)}
.sheet{width:794px;min-height:1123px;margin:28px auto;background:var(--bg);padding:60px 64px 84px;position:relative;
box-shadow:0 1px 2px rgba(29,43,36,.08),0 12px 32px rgba(29,43,36,.10)}
.mast{display:flex;justify-content:space-between;gap:16px;font:10.5px/1.2 var(--mono);letter-spacing:.14em;color:var(--ink3);text-transform:uppercase}
h1{font:600 54px/1.02 var(--serif);letter-spacing:-.025em;margin:40px 0 0;font-variation-settings:"opsz" 144}
.lead{font-size:14px;line-height:1.6;color:var(--ink2);margin:16px 0 0;max-width:540px}
.hero{display:grid;grid-template-columns:300px minmax(0,1fr);gap:34px;align-items:center;margin-top:24px}
.clock{display:block}
.story{font-size:13.5px;line-height:1.7;color:var(--ink2)}.story p{margin:0 0 12px}.story p:last-child{margin:0}
.m{font-family:var(--mono);font-size:.92em;font-variant-numeric:tabular-nums}
.bigs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:22px;margin-top:28px}
.big{padding-top:14px;border-top:2px solid var(--ink)}
.bv{font:600 46px/1 var(--serif);letter-spacing:-.02em;white-space:nowrap;font-variation-settings:"opsz" 144}
.bu{font:400 16px/1 var(--serif);color:var(--ink2);margin-left:6px;letter-spacing:0}
.bd{font-size:12.5px;color:var(--ink2);margin-top:8px;line-height:1.45}
.sec{margin-top:30px}
.sech{display:flex;justify-content:space-between;align-items:center;gap:12px;font-size:11px;letter-spacing:.1em;color:var(--ink3);text-transform:uppercase;margin-bottom:10px}
.leg{display:inline-flex;gap:12px;letter-spacing:0;text-transform:none}.leg span{display:inline-flex;align-items:center;gap:5px}
.dot{width:8px;height:8px;border-radius:50%%;display:inline-block;flex:none}
.dot.gap{background:%(gap)s;box-shadow:inset 0 0 0 1px %(gapline)s}
.strip,.sbar{display:block;max-width:100%%;height:auto}
.axis{position:relative;height:14px;font:9.5px/1.4 var(--mono);color:var(--ink3);margin-top:5px}.axis span{position:absolute;top:0;white-space:nowrap}
.slegend{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:8px;font-size:11px;color:var(--ink2)}
.slegend span{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}.slegend b{font-weight:400}
.foot{position:absolute;left:64px;right:64px;bottom:34px;display:flex;justify-content:space-between;gap:16px;font-size:10.5px;color:var(--ink3);border-top:1px solid var(--line);padding-top:10px}
h2{font:600 30px/1.15 var(--serif);letter-spacing:-.02em;margin:30px 0 4px;font-variation-settings:"opsz" 72}
h3{font:600 17px/1.25 var(--serif);margin:26px 0 8px}
.sub{font-size:12.5px;color:var(--ink2);margin-bottom:6px}
.muted{color:var(--ink3)}.small{font-size:11px}
.met{display:grid;grid-template-columns:236px 58px minmax(0,1fr);gap:14px;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);font-size:12.5px}
.mv{font:600 20px/1 var(--serif);text-align:right;white-space:nowrap}.mv small{font:400 11px var(--sans);color:var(--ink3);margin-left:2px}
.mstrip{display:flex;align-items:center;gap:10px}.mstrip svg{display:block;flex:none}.mn{font:9px var(--mono);color:var(--ink3);white-space:nowrap}
table{width:100%%;border-collapse:collapse;font-size:10.5px}
th{text-align:left;font-weight:600;font-size:9px;letter-spacing:.06em;text-transform:uppercase;color:var(--ink2);padding:6px 7px;border-bottom:1px solid var(--ink);white-space:nowrap}
td{padding:5px 7px;border-bottom:1px solid var(--line);vertical-align:top}
td.n,th.n{text-align:right}td.n,td.m{font-family:var(--mono);font-variant-numeric:tabular-nums;white-space:nowrap}
td.x{color:var(--ink2);white-space:nowrap}
table.kv td:first-child{color:var(--ink2)}table.kv td.n{width:30%%}
.note{font-size:11.5px;color:var(--ink2);line-height:1.65;border-left:2px solid var(--line);padding-left:12px;margin:10px 0}
.two{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:26px}
.colophon{margin-top:22px;font-size:10.5px;color:var(--ink3);line-height:1.6}
@page{size:A4;margin:16mm 17mm 18mm;background:%(bg)s;
 @bottom-left{content:"GARDA-IoT · Edge IDS/IPS · laporan otomatis dari log Raspberry Pi";font-family:%(sans)s;font-size:8pt;color:%(ink3)s;vertical-align:top;padding-top:5mm}
 @bottom-right{content:counter(page) " / " counter(pages);font-family:%(mono)s;font-size:8pt;color:%(ink3)s;vertical-align:top;padding-top:5mm}}
@page :first{margin:0;@bottom-left{content:none}@bottom-right{content:none}}
@media print{
 html,body{background:var(--bg)}
 .sheet{width:auto;min-height:0;margin:0;padding:0;box-shadow:none;background:transparent}
 .cover{height:297mm;padding:16mm 17mm 0;overflow:hidden;break-after:page}
 .cover .foot{left:17mm;right:17mm;bottom:9mm}
 .flow{break-before:page}.flow .foot{display:none}
 .met,tr,.big,.hero{break-inside:avoid}
 h2,h3,.sech{break-after:avoid}
 thead{display:table-header-group}
}
"""


def render_report_html(summary: dict[str, Any], meta: dict[str, Any], for_pdf: bool = False) -> str:
    """Laporan gaya R3 "Editorial": halaman sampul (jam 24 jam, 3 angka utama, strip aktivitas,
    state IDS), halaman respons + catatan insiden, lalu lampiran angka lengkap & metodologi.
    for_pdf=True: tanpa tautan font online (dicetak Chromium di Pi tanpa internet)."""
    k, w, t = summary["kpi"], summary["waktu_detik"], summary["telemetri"]
    p = summary["periode"]
    t0, t1 = float(p["dari_unix"]), float(p["sampai_unix"])
    span = t1 - t0
    per = periode_teks(t0, t1)
    outcome, p1, p2 = _r3_story(summary)
    act = summary.get("aktivitas") or {}
    strip, has_gap = _svg_strip(act) if act else ("", False)
    times = [i["terkonfirmasi_unix"] for i in summary["insiden"] if i.get("terkonfirmasi_unix") is not None]
    jenis = jenis_laporan(span)
    title_words = durasi_kata(span)
    leg = (f'<span><i class="dot" style="background:{R3["acc"]}"></i>serangan</span>'
           f'<span><i class="dot" style="background:{R3["block"]}"></i>diblokir</span>'
           + ('<span><i class="dot gap"></i>tanpa data</span>' if has_gap else ""))
    strip_html = (f'<div class="sec"><div class="sech"><span>Sepanjang periode · {escape(_step_label(act["ember_detik"]))}'
                  f'</span><span class="leg">{leg}</span></div>{strip}{_strip_axis(t0, t1)}</div>') if strip else ""

    def srow(label, s):
        return (f'<tr><td>{escape(label)}</td><td class="n">{s["n"]}</td><td class="n">{_sec(s["mean"])}</td>'
                f'<td class="n">{_sec(s["median"])}</td><td class="n">{_sec(s["min"])}</td><td class="n">{_sec(s["max"])}</td></tr>')

    def kv(label, value):
        return f'<tr><td>{escape(label)}</td><td class="n">{value}</td></tr>'

    run_rows = "".join(
        f'<tr><td class="m">{escape(str(r["run_id"]))}</td><td>{escape(str(r["skenario"] or ""))}</td>'
        f'<td class="m">{escape(str(r["mulai"]))}</td><td class="m">{escape(str(r["selesai"]))}</td>'
        f'<td class="n">{_sec(r["deteksi_s"])}</td><td class="n">{_sec(r["blokir_s"])}</td></tr>'
        for r in summary["run_uji"])
    ev_items = list(summary["event"].items())
    half = (len(ev_items) + 1) // 2

    def ev_table(items):
        body = "".join(f'<tr><td class="m">{escape(str(n))}</td><td class="n">{_id_num(c, 0)}</td></tr>' for n, c in items)
        return f'<table class="kv"><tbody>{body or "<tr><td class=muted>–</td></tr>"}</tbody></table>'
    ev_html = (f'<div class="two">{ev_table(ev_items[:half])}{ev_table(ev_items[half:])}</div>' if len(ev_items) > 6
               else ev_table(ev_items))
    mitre_rows = "".join(f"<tr><td>{escape(a)}</td><td class=\"m\">{escape(b)}</td><td>{escape(c)}</td>"
                         f"<td>{escape(d)}</td><td>{escape(e)}</td></tr>" for a, b, c, d, e in MITRE_ROWS)
    sel = ", ".join(CATEGORIES[c]["label"] for c in meta.get("kategori", []) if c in CATEGORIES)
    css = R3_CSS % dict(R3, serif=R3_SERIF, sans=R3_SANS, mono=R3_MONO)
    fonts = "" if for_pdf or not WEBFONTS else (
        '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
        f'<link rel="stylesheet" href="{escape(R3_FONTS_URL)}">')
    mast2 = f'<div class="mast"><span>GARDA-IoT</span><span>{escape(per)}</span></div>'
    ttd = f"{_tgl(t1, False).upper()}"
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Laporan GARDA-IoT · {escape(per)}</title>{fonts}
<style>{css}</style></head><body>

<section class="sheet cover">
<div class="mast"><span>GARDA-IoT</span><span>{escape(jenis)} · {escape(ttd)}</span></div>
<h1>{escape(title_words)}<br>di tepi jaringan.</h1>
<p class="lead">{escape(per)}. Satu perangkat ESP32, satu Raspberry Pi 5, dan {_id_num(t["sampel"], 0)} sampel telemetri. {escape(outcome)}</p>
<div class="hero">{_svg_clock(times, t0, t1)}<div class="story"><p>{p1}</p><p>{p2}</p></div></div>
<div class="bigs">{_r3_bigs(summary)}</div>
{strip_html}
<div class="sec"><div class="sech"><span>Keadaan IDS sepanjang periode</span></div>{_state_bar(t["state"])}</div>
<div class="foot"><span>Edge IDS/IPS · laporan otomatis dari log Raspberry Pi</span><span>1</span></div>
</section>

<section class="sheet flow">
{mast2}
<h2>Seberapa cepat sistem bereaksi</h2>
<div class="sub">Median dalam detik. Titik = satu insiden (atau satu run uji), garis = median.</div>
{_r3_metrics(summary)}
<h2>Catatan insiden</h2>
{_r3_incidents(summary)}
<div class="foot"><span>MITRE ATT&amp;CK T0814 · T1499.002 · D3FEND D3-ITF</span><span>Respons &amp; insiden</span></div>
</section>

<section class="sheet flow">
{mast2}
<h2>Lampiran: angka lengkap</h2>
<div class="sub">Semua angka di laporan ini juga tersedia di ringkasan.json pada paket yang sama.</div>
<h3>Waktu respons (detik)</h3>
<table><thead><tr><th>Ukuran</th><th class="n">n</th><th class="n">Rata-rata</th><th class="n">Median</th><th class="n">Min</th><th class="n">Maks</th></tr></thead><tbody>
{"".join(srow(title, w[key]) for title, key, _, _ in R3_METRICS)}
</tbody></table>
<p class="note">"Awal serangan uji" diambil dari event LABEL_CHANGED (label dos) yang ditulis dos_attack.py, sehingga hanya tersedia untuk run uji. Ukuran lain dihitung per case_id dari events.jsonl.</p>
<div class="two"><div>
<h3>Ringkasan</h3>
<table class="kv"><tbody>
{kv("DoS terkonfirmasi", _id_num(k["insiden_dos_terkonfirmasi"], 0))}
{kv("Episode anomali ML", _id_num(k["episode_anomali_ml"], 0))}
{kv("Disaring lapisan stateful (%)", _id_num(k["disaring_lapisan_stateful_persen"], 2))}
{kv("Konfirmasi ditahan (tanpa trafik)", _id_num(k["konfirmasi_ditahan_gerbang_trafik"], 0))}
{kv("Auto block", _id_num(k["auto_block"], 0))}
{kv("Auto block gagal", _id_num(k["auto_block_gagal"], 0))}
{kv("Blokir diperpanjang", _id_num(k["blokir_diperpanjang"], 0))}
{kv("Alert Telegram terkirim / gagal", f'{_id_num(k["telegram_alert_terkirim"], 0)} / {_id_num(k["telegram_alert_gagal"], 0)}')}
{kv("Keterkiriman Telegram (%)", _id_num(k["telegram_keterkiriman_persen"], 2))}
{kv("Gangguan koneksi bot Telegram", _id_num(k["telegram_gangguan_koneksi"], 0))}
{kv("IGNORE operator / tanpa respons", f'{_id_num(k["ignore_operator"], 0)} / {_id_num(k["tanpa_respons_operator"], 0)}')}
{kv("Run uji DoS", _id_num(k["run_uji_dos"], 0))}
</tbody></table>
</div><div>
<h3>Ketersediaan telemetri</h3>
<table class="kv"><tbody>
{kv("Sampel telemetri", _id_num(t["sampel"], 0))}
{kv("Laju (sampel/detik)", _id_num(t["laju_per_detik"], 3))}
{kv("Cakupan waktu (%)", _id_num(t["cakupan_persen"], 2))}
{kv("Jeda > 10 detik", _id_num(t["jeda_lebih_10s"], 0))}
{kv("Jeda terpanjang (s)", _id_num(t["jeda_terpanjang_s"], 1))}
{kv("Label normal, RF & XGB menebak DoS", f'{_id_num(t["ml_dos_pada_label_normal"], 0)} / {_id_num(t["sampel_label_normal"], 0)}')}
{kv("Salah tebak ML per sampel (%)", _id_num(t["fpr_sampel_ml_persen"], 2))}
</tbody></table>
</div></div>
{('<h3>Run uji DoS</h3><table><thead><tr><th>Run</th><th>Skenario</th><th>Mulai</th><th>Selesai</th><th class="n">Deteksi (s)</th><th class="n">Blokir (s)</th></tr></thead><tbody>' + run_rows + '</tbody></table>') if run_rows else ''}
<h3>Jumlah event</h3>
{ev_html}
<h3>Pemetaan ancaman &amp; respons</h3>
<table><thead><tr><th>Kerangka</th><th>ID</th><th>Teknik</th><th>Taktik</th><th>Di GARDA</th></tr></thead><tbody>{mitre_rows}</tbody></table>
<h3>Catatan metodologi</h3>
<p class="note">Semua waktu berasal dari jam Raspberry Pi (timestamp_unix pada events.jsonl dan telemetry.jsonl), ditampilkan dalam {escape(TZ_NAME)} (UTC{TZ_OFFSET_HOURS:+d}). Waktu alert di Wazuh tidak dipakai karena jam VM Wazuh bisa tertinggal saat laptop tidur.
"Episode anomali ML" = case_id yang pernah mendapat ANOMALY_DETECTED. "Disaring lapisan stateful" = episode yang tidak berlanjut ke DOS_CONFIRMED.
"Salah tebak ML per sampel" hanya menghitung sampel berlabel normal tanpa blokir aktif; nilai ini adalah perilaku model, bukan alarm sistem.
Strip aktivitas: merah = ada sampel state DoS, hijau tua = ada blokir aktif, krem = normal, kotak bergaris = tidak ada telemetri.</p>
<div class="colophon">Kategori dalam paket: {escape(sel or '–')} · Integritas file: SHA256SUMS.txt · Dibuat {escape(str(meta.get('dibuat', '')))} {escape(TZ_NAME)} · Paket {escape(str(meta.get('paket', '')))} · GARDA-IoT laporan v{VERSION}</div>
<div class="foot"><span>GARDA-IoT · lampiran</span><span class="m">{escape(str(meta.get('paket', '')))}</span></div>
</section>
</body></html>"""


# ---------------------------------------------------------------------------
# PDF A4 (Chromium headless; opsional, gagal = paket tetap dibuat tanpa PDF)
# ---------------------------------------------------------------------------

CHROMIUM_CMD: list[str] | None = None        # override (dipakai tes)


def _chromium_cmd() -> list[str] | None:
    if CHROMIUM_CMD:
        return list(CHROMIUM_CMD)
    if CHROMIUM:
        if os.path.exists(CHROMIUM):
            return [CHROMIUM]
        found = shutil.which(CHROMIUM)
        return [found] if found else None
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        found = shutil.which(name)
        if found:
            return [found]
    return None


def html_to_pdf(html: str, out_pdf: str, timeout: float | None = None) -> str | None:
    """Cetak HTML ke PDF A4 dengan Chromium headless tanpa akses jaringan.
    Kembalikan None bila berhasil, atau alasan singkat bila gagal."""
    cmd = _chromium_cmd()
    if not cmd:
        return "Chromium tidak ditemukan"
    # Tanpa sumber luar: <link> (font web dsb.) dibuang supaya Chromium tidak menunggu jaringan.
    html = re.sub(r"<link\b[^>]*>", "", html, flags=re.I)
    work = tempfile.mkdtemp(prefix="garda_pdf_", dir=TMP_DIR)
    try:
        src = os.path.join(work, "laporan.html")
        with open(src, "w", encoding="utf-8") as f:
            f.write(html)
        prof = os.path.join(work, "profil")
        os.makedirs(prof)
        env = dict(os.environ, HOME=work, XDG_CONFIG_HOME=work, XDG_CACHE_HOME=work)
        args = cmd + ["--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
                      "--disable-extensions", "--no-first-run", "--no-default-browser-check",
                      "--disable-background-networking", "--disable-sync", "--disable-component-update",
                      "--disable-default-apps", "--disable-breakpad", "--mute-audio", "--hide-scrollbars",
                      "--host-resolver-rules=MAP * ~NOTFOUND",
                      f"--user-data-dir={prof}", "--no-pdf-header-footer", f"--print-to-pdf={out_pdf}",
                      Path(src).resolve().as_uri()]
        kw: dict[str, Any] = {"start_new_session": True} if os.name != "nt" else {}
        proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, **kw)
        try:
            _, err = proc.communicate(timeout=timeout or PDF_TIMEOUT)
        except subprocess.TimeoutExpired:
            try:
                if os.name != "nt":
                    os.killpg(proc.pid, 9)
                else:
                    proc.kill()
            except OSError:
                pass
            proc.communicate()
            return "Chromium melewati batas waktu"
        try:
            with open(out_pdf, "rb") as f:
                ok = f.read(5) == b"%PDF-"
        except OSError:
            ok = False
        if not ok:
            tail = (err or b"").decode("utf-8", "replace").strip().splitlines()[-1:] or [f"kode keluar {proc.returncode}"]
            return "Chromium gagal: " + tail[0][:160]
        return None
    except OSError as exc:
        return f"Chromium gagal dijalankan: {exc}"
    finally:
        shutil.rmtree(work, ignore_errors=True)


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
        extra = _build_files(stage, root, parts, cats, fmts, split, tel_res, created, label,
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
            "pdf": extra["pdf"],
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
    return {"root": root, "parts": len(parts), "files": len(manifest_files) + 2, "kpi": overall_res["kpi"],
            "pdf": extra["pdf"]}


def _build_files(stage, root, parts, cats, fmts, split, tel_res, created, label,
                 manifest_files, overall, part_summaries):
    t0, t1 = parts[0][0], parts[-1][1]
    pdf = {"dibuat": False, "file": None, "alasan": None, "detik": None}
    main_res = None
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
            main_res = res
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

        # --- PDF A4 laporan utama ---
        if "html" in fmts:
            if not PDF_ENABLED:
                pdf["alasan"] = "dimatikan (GARDA_REPORTS_PDF=0)"
            else:
                pdf_res = main_res if len(parts) == 1 else overall_res
                pdf_name = "laporan.pdf" if len(parts) == 1 else "LAPORAN_SELURUH_PERIODE.pdf"
                meta = {"dibuat": created, "paket": label or root, "kategori": cats}
                tmp_pdf = os.path.join(stage, "_laporan_tmp.pdf")
                t_pdf = time.time()
                why = html_to_pdf(render_report_html(pdf_res, meta, for_pdf=True), tmp_pdf)
                pdf["detik"] = round(time.time() - t_pdf, 1)
                if why is None:
                    w = _HashingWriter(stage, f"{root}/{pdf_name}")
                    with open(tmp_pdf, "rb") as f:
                        for chunk in iter(lambda: f.read(262144), b""):
                            w.write(chunk)
                    w.close()
                    manifest_files.append({"path": f"{root}/{pdf_name}", "rows": None, "bytes": w.size,
                                           "sha256": w.sha.hexdigest()})
                    pdf.update(dibuat=True, file=pdf_name)
                else:
                    pdf["alasan"] = why
                try:
                    os.unlink(tmp_pdf)
                except OSError:
                    pass

        readme = README_TEXT.format(
            dari=fmt_local(t0), sampai=fmt_local(t1), zona=TZ_NAME, dibuat=created,
            bagian=len(parts), pecah=SPLITS[split]["label"],
            kategori=", ".join(CATEGORIES[c]["label"] for c in cats) or "-",
            format=", ".join(fmts), tel=tel_res,
            pdf=("ya (" + pdf["file"] + ")") if pdf["dibuat"] else ("tidak - " + (pdf["alasan"] or "format Laporan tidak dipilih"))
        ).encode("utf-8")
        w = _HashingWriter(stage, f"{root}/BACA_SAYA.txt")
        w.write(readme)
        w.close()
        manifest_files.append({"path": f"{root}/BACA_SAYA.txt", "rows": None, "bytes": w.size,
                               "sha256": w.sha.hexdigest()})
    return {"pdf": pdf}


README_TEXT = """GARDA-IoT · paket laporan & log
================================

Periode   : {dari} s.d. {sampai} {zona}
Dibuat    : {dibuat} {zona}
Dipecah   : {pecah} ({bagian} bagian)
Kategori  : {kategori}
Format    : {format}   (telemetri: {tel})
PDF A4    : {pdf}

Isi tiap folder bagian
----------------------
laporan.html      Laporan siap baca (buka di browser; Ctrl+P untuk mencetak).
laporan.pdf       Laporan yang sama dalam PDF A4 (dibuat otomatis di Pi bila Chromium tersedia).
                  Bila dipecah: LAPORAN_SELURUH_PERIODE.html/.pdf di folder utama.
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
        resp.headers["X-Garda-PDF"] = "ya" if res["pdf"]["dibuat"] else "tidak"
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
