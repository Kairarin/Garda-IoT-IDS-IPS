#!/usr/bin/env python3
"""Uji layanan Laporan & Log (edge-server/garda_reports.py) dengan data buatan.

Tidak menyentuh data asli. Data: 2 hari telemetri (tiap 5 dtk), event dari
semua kategori, rotasi log (.1 dan .2.gz), satu jeda telemetri 30 menit,
dan nilai berbahaya untuk Excel (formula injection).

Pemakaian: python test_reports.py <folder berisi garda_reports.py>
"""
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=7))
T0 = datetime(2026, 12, 21, 0, 0, tzinfo=TZ).timestamp()   # Senin 21-12-2026 00:00 WIB
FAIL = []


def check(cond, msg):
    print(("LULUS  " if cond else "GAGAL  ") + msg)
    if not cond:
        FAIL.append(msg)


def iso(t):
    return datetime.fromtimestamp(t, TZ).isoformat(timespec="milliseconds")


def make_data(d):
    """Kembalikan daftar (ts, kategori) event yang ditulis, untuk pembanding."""
    tel_lines, ev_lines, ds_rows, truth = [], [], [], []
    gap = (T0 + 30 * 3600, T0 + 30 * 3600 + 1800)
    t = T0
    while t < T0 + 2 * 86400:
        if not (gap[0] <= t < gap[1]):
            atk = (t - T0) % 21600 < 60          # serangan 60 dtk tiap 6 jam
            tel_lines.append({
                "producer": "garda-iot", "timestamp": iso(t), "timestamp_unix": round(t, 3),
                "event_type": "telemetry", "device_id": "ESP32-IDS-01",
                "interval_ms": 500, "rtt_ms": 300 if atk else 20, "jitter_ms": 3,
                "packet_rate_pps": 30.0 if atk else 1.5,
                "rf_prediction": "dos" if atk else "normal", "xgb_prediction": "dos" if atk else "normal",
                "final_state": "DOS ATTACK IN PROGRESS" if atk else "NORMAL",
                "attack_counter": 10 if atk else 0, "block_active": False,
                "label": "dos" if atk else "normal", "src_ip": "10.200.0.2" if atk else "unknown"})
            ds_rows.append([f"{t:.3f}", 0, "ESP32-IDS-01", 500, 20, 3, 1.5, "normal",
                            "normal", "normal", "NORMAL", "NORMAL", 0, 0])
        t += 5

    def ev(ts, etype, name, cat, **kw):
        ev_lines.append({"producer": "garda-iot", "timestamp": iso(ts), "timestamp_unix": round(ts, 3),
                         "event_type": etype, "event_name": name, **kw})
        truth.append((ts, cat))

    for k in range(8):                           # tiap 6 jam
        base = T0 + k * 21600
        cid = f"GARDA-T-{k:04d}"
        ev(base + 1, "experiment_event", "LABEL_CHANGED", "eksperimen", label="dos", run_id=f"r{k}")
        ev(base + 2, "system_event", "ANOMALY_DETECTED", "deteksi", case_id=cid)
        ev(base + 7, "security_event", "DOS_CONFIRMED", "insiden", case_id=cid,
           src_ip="=HYPERLINK(\"http://x\")" if k == 0 else "10.200.0.2",
           mitre={"ics": {"id": "T0814"}, "enterprise": {"id": "T1499.002"}})
        ev(base + 8, "notification_event", "TELEGRAM_ALERT_SENT", "notifikasi", case_id=cid)
        ev(base + 18, "security_event", "AUTO_BLOCK", "insiden", case_id=cid, src_ip="10.200.0.2",
           block_duration_seconds=60, d3fend={"id": "D3-ITF"})
        ev(base + 61, "experiment_event", "LABEL_CHANGED", "eksperimen", label="normal", run_id=f"r{k}")
        ev(base + 80, "security_event", "BLOCK_EXPIRED", "insiden", case_id=cid)
        ev(base + 90, "system_event", "RECOVERY_COMPLETE", "insiden", case_id=cid)
        ev(base + 600, "operator_action", "IGNORE_APPLIED", "operator", case_id=cid)
        ev(base + 900, "system_event", "SERVER_STARTED", "sistem")

    # Rotasi: hari 1 pagi -> .2.gz, hari 1 sisa -> .1, hari 2 -> file aktif.
    def write_rotated(name, lines, dump):
        c1, c2 = T0 + 12 * 3600, T0 + 86400
        old = [x for x in lines if x["timestamp_unix"] < c1]
        mid = [x for x in lines if c1 <= x["timestamp_unix"] < c2]
        new = [x for x in lines if x["timestamp_unix"] >= c2]
        with gzip.open(os.path.join(d, name + ".2.gz"), "wt") as f:
            f.writelines(dump(x) for x in old)
        with open(os.path.join(d, name + ".1"), "w") as f:
            f.writelines(dump(x) for x in mid)
        with open(os.path.join(d, name), "w") as f:
            f.writelines(dump(x) for x in new)
        os.utime(os.path.join(d, name + ".2.gz"), (c1, c1))
        os.utime(os.path.join(d, name + ".1"), (c2, c2))

    def dumps(x):
        return json.dumps(x) + "\n"

    write_rotated("telemetry.jsonl", tel_lines, dumps)
    ev_lines.sort(key=lambda x: x["timestamp_unix"])
    write_rotated("events.jsonl", ev_lines, dumps)
    with open(os.path.join(d, "dataset.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["timestamp_unix", "timestamp_esp", "device_id", "interval_ms", "rtt_ms", "jitter_ms",
                    "packet_rate", "label_aktual", "prediksi_rf", "prediksi_xgb", "temporary_status",
                    "final_status", "attack_counter", "recovery_counter"])
        w.writerows(ds_rows)
    return tel_lines, truth, len(ds_rows)


def load(folder, d, tmp):
    os.environ.update(GARDA_ENV_FILE="/nonexistent", GARDA_LOG_DIR=d,
                      GARDA_CSV_FILE=os.path.join(d, "dataset.csv"), GARDA_REPORTS_TMP=tmp,
                                            GARDA_REPORTS_MIN_FREE_MB="1")
    spec = importlib.util.spec_from_file_location("garda_reports", os.path.join(folder, "garda_reports.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def zip_files(path):
    z = zipfile.ZipFile(path)
    names = z.namelist()
    root = names[0].split("/")[0]
    sums = {}
    for line in z.read(f"{root}/SHA256SUMS.txt").decode().splitlines():
        h, n = line.split("  ", 1)
        sums[n] = h
    bad = [n for n, h in sums.items() if hashlib.sha256(z.read(f"{root}/{n}")).hexdigest() != h]
    return z, root, names, sums, bad


def csv_rows(z, name):
    data = z.read(name).decode("utf-8-sig")
    return list(csv.reader(io.StringIO(data)))


def main():
    folder = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                             os.path.join(os.path.dirname(__file__), "..", "edge-server"))
    work = tempfile.mkdtemp(prefix="garda_rep_test_")
    d, tmp = os.path.join(work, "log"), os.path.join(work, "tmp")
    os.makedirs(d)
    os.makedirs(tmp)
    try:
        tel, truth, n_ds = make_data(d)
        g = load(folder, d, tmp)

        # --- kategori ---
        check(g.event_category({"event_type": "security_event", "event_name": "AUTO_BLOCK"}) == "insiden",
              "AUTO_BLOCK -> insiden")
        check(g.event_category({"event_type": "system_event", "event_name": "ANOMALY_DETECTED"}) == "deteksi",
              "ANOMALY_DETECTED -> deteksi")
        check(g.event_category({"event_type": "notification_event", "event_name": "TELEGRAM_ALERT_SENT"})
              == "notifikasi", "TELEGRAM_ALERT_SENT -> notifikasi")
        check(g.event_category({"event_name": "LABEL_CHANGED"}) == "eksperimen", "LABEL_CHANGED -> eksperimen")

        # --- pembagian waktu ---
        parts = g.split_range(T0 + 5 * 3600, T0 + 25 * 3600, "8h")
        edges = [datetime.fromtimestamp(a, TZ).strftime("%H:%M") for a, _ in parts]
        check(edges == ["05:00", "08:00", "16:00", "00:00"], f"shift 8 jam mulai 00/08/16 WIB ({edges})")
        wk = g.split_range(T0 - 2 * 86400, T0 + 3 * 86400, "7d")
        check(datetime.fromtimestamp(wk[1][0], TZ).strftime("%a %H:%M") == "Mon 00:00", "minggu mulai Senin 00:00")
        try:
            g.split_range(T0, T0 + 30 * 86400, "1h")
            check(False, "lebih dari MAX_PARTS bagian ditolak")
        except ValueError:
            check(True, "lebih dari MAX_PARTS bagian ditolak")

        # --- pembacaan rentang lintas file rotasi (termasuk .gz) ---
        a, b = T0 + 11 * 3600, T0 + 26 * 3600            # melewati .2.gz -> .1 -> aktif
        got = [ts for ts, _ in g.iter_lines(os.path.join(d, "telemetry.jsonl"), a, b)]
        want = [x["timestamp_unix"] for x in tel if a <= x["timestamp_unix"] < b]
        check(got == want, f"telemetri lintas rotasi lengkap dan urut ({len(got)} = {len(want)})")
        a2, b2 = T0 + 30 * 3600 + 123.4, T0 + 47 * 3600 + 0.5
        got2 = [ts for ts, _ in g.iter_lines(os.path.join(d, "telemetry.jsonl"), a2, b2)]
        want2 = [x["timestamp_unix"] for x in tel if a2 <= x["timestamp_unix"] < b2]
        check(got2 == want2, "batas rentang tepat (t0 <= ts < t1) di file aktif besar (binary search)")

        # --- ekspor satu paket 24 jam, semua kategori + semua format ---
        out = os.path.join(work, "a.zip")
        res = g.build_export(T0, T0 + 86400, list(g.CATEGORIES), ["csv", "jsonl", "html"], "none", "raw", out)
        z, root, names, sums, bad = zip_files(out)
        check(not bad and len(sums) >= 10, f"SHA256SUMS cocok untuk {len(sums)} file")
        for f in ("BACA_SAYA.txt", "manifest.json", "laporan.html", "ringkasan.json"):
            check(f"{root}/{f}" in names, f"paket memuat {f}")
        man = json.loads(z.read(f"{root}/manifest.json"))
        check(man.get("bagian") == 1, "manifest: 1 bagian")
        rows = csv_rows(z, f"{root}/telemetri.csv")
        n_tel = sum(1 for x in tel if T0 <= x["timestamp_unix"] < T0 + 86400)
        check(len(rows) - 1 == n_tel, f"telemetri.csv = {n_tel} baris")
        ins = csv_rows(z, f"{root}/insiden.csv")
        n_ins = sum(1 for ts, c in truth if c == "insiden" and T0 <= ts < T0 + 86400)
        check(len(ins) - 1 == n_ins, f"insiden.csv = {n_ins} baris")
        src_col = ins[0].index("src_ip")
        check(any(r[src_col].startswith("'=") for r in ins[1:]), "nilai '=...' dinetralkan untuk Excel")
        check("T0814" in z.read(f"{root}/insiden.csv").decode("utf-8-sig"), "kolom MITRE terisi")
        ds = csv_rows(z, f"{root}/dataset_ml.csv")
        check(ds[0][0] == "timestamp_unix" and len(ds) - 1 == n_tel, "dataset_ml.csv utuh dengan header asli")
        summ = json.loads(z.read(f"{root}/ringkasan.json"))
        check(summ["kpi"]["insiden_dos_terkonfirmasi"] == 4, "ringkasan: 4 DoS terkonfirmasi")
        html = z.read(f"{root}/laporan.html").decode()
        check("<script" not in html.lower(), "laporan HTML tanpa script")
        check("=HYPERLINK(&quot;" in html or "=HYPERLINK(&#34;" in html or "HYPERLINK(\"" not in html,
              "isi laporan HTML di-escape")

        # --- ekspor dipecah per hari, telemetri per menit ---
        out2 = os.path.join(work, "b.zip")
        res2 = g.build_export(T0, T0 + 2 * 86400, ["insiden", "telemetri"], ["csv", "html"], "24h", "60s", out2)
        z2, root2, names2, sums2, bad2 = zip_files(out2)
        check(res2["parts"] == 2 and not bad2, "pecah per hari: 2 bagian, checksum cocok")
        check(f"{root2}/RINGKASAN_PER_BAGIAN.csv" in names2 and f"{root2}/LAPORAN_SELURUH_PERIODE.html" in names2,
              "ada ringkasan seluruh periode + per bagian")
        agg = csv_rows(z2, f"{root2}/2026-12-22/telemetri_60s.csv")
        hdr = agg[0]
        n_col = hdr.index("jumlah_sampel")
        total = sum(int(r[n_col]) for r in agg[1:])
        n_day2 = sum(1 for x in tel if T0 + 86400 <= x["timestamp_unix"] < T0 + 2 * 86400)
        check(total == n_day2, f"agregasi per menit tidak kehilangan sampel ({total} = {n_day2})")
        check(len(agg) - 1 < 1440, "menit dalam jeda 30 menit tidak dibuat-buat")

        # --- validasi masukan ---
        for args, why in (((T0 + 10, T0), ["insiden"], ["csv"]), "akhir sebelum awal"), \
                         (((T0, T0 + 200 * 86400), ["insiden"], ["csv"]), "lebih dari batas hari"), \
                         (((T0, T0 + 3600), ["insiden"], ["exe"]), "format tidak dikenal"):
            (t0, t1), cats, fmts = args
            try:
                g.build_export(t0, t1, cats, fmts, "none", "raw", os.path.join(work, "x.zip"))
                check(False, f"ditolak: {why}")
            except g.ExportError:
                check(True, f"ditolak: {why}")
        check(not [n for n in os.listdir(tmp) if n.startswith("garda_stage_")], "folder sementara dibersihkan")

        # --- HTTP ---
        app = g.create_app()
        c = app.test_client()
        lan = {"REMOTE_ADDR": "100.65.246.32"}          # laptop lewat Tailscale
        check(c.get("/healthz").status_code == 200, "/healthz terbuka (untuk cek service)")
        check(c.get("/api/info", environ_base={"REMOTE_ADDR": "8.8.8.8"}).status_code == 403, "IP publik ditolak")
        check(c.get("/api/export?preset=1h&cats=insiden&fmt=csv", environ_base={"REMOTE_ADDR": "192.168.1.50"})
              .status_code == 403, "perangkat lain di WiFi (LAN) ditolak secara default")
        r = c.get("/", environ_base={"REMOTE_ADDR": "192.168.1.50"})
        check(r.status_code == 403 and b"Tailscale" in r.get_data(), "halaman menjelaskan harus lewat Tailscale")
        check(c.get("/api/info", environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 403,
              "loopback ditolak (jalur tunnel)")
        check(c.get("/api/info", environ_base=lan, headers={"X-Forwarded-For": "1.2.3.4"}).status_code == 403,
              "permintaan lewat proxy ditolak")
        r = c.get("/api/info", environ_base={"REMOTE_ADDR": "100.65.246.32"})
        check(r.status_code == 200 and r.get_json()["zona"] == "WIB", "Tailscale diizinkan, /api/info jalan")
        r = c.get(f"/api/preview?preset=8h&split=1h&end_unix={T0 + 86400}", environ_base=lan)
        j = r.get_json()
        check(r.status_code == 200 and j["bagian"] == 8, "preview shift 8 jam per jam = 8 bagian")
        check(c.get("/api/preview?preset=8h&end_unix=nan", environ_base=lan).status_code == 400, "end_unix=nan ditolak")
        check(c.get("/api/preview?preset=99h", environ_base=lan).status_code == 400, "preset asing ditolak")
        r = c.get(f"/api/export?preset=6h&end_unix={T0 + 86400}&cats=insiden,deteksi&fmt=csv,html&split=none",
                  environ_base=lan)
        body = r.get_data()
        check(r.status_code == 200 and body[:2] == b"PK" and int(r.headers["Content-Length"]) == len(body),
              "unduhan ZIP lewat HTTP utuh")
        check("attachment" in r.headers.get("Content-Disposition", ""), "header unduhan benar")
        r = c.get("/", environ_base=lan)
        check(r.status_code == 200 and b"Laporan" in r.get_data(), "halaman unduh tersaji")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print()
    print("SEMUA LULUS" if not FAIL else f"{len(FAIL)} GAGAL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
