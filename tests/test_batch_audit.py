#!/usr/bin/env python3
"""Uji garda_batch_audit.py dengan data buatan (tidak menyentuh data asli).

Skenario: batch 2 run + 1 run pilot.
  run 1 (sah): K kembali ke 0 sekali di tengah serangan (konfirmasi terlambat),
               hitungan pemulihan terputus sekali, 5 request sukses setelah blokir;
  run 2 (tidak sah): satu sampel noise ML tepat sebelum trafik serangan datang;
  pilot: tanpa log monitor;
  plus satu DOS_CONFIRMED palsu di periode normal dan noise ML 10 % di periode normal.
Pemakaian: python test_batch_audit.py <folder berisi garda_batch_audit.py>
"""
import csv
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=7))
T0 = 1797908400  # detik bulat
FAIL = []

# Satuan indeks = 0,5 s relatif terhadap T0.
RUNS = [
    dict(rid="20261222-RUN1", group="batch", sah="ya", k=0, s=0, confirm=16, block=40, reset_at=6, noise_at=None,
         recover=60, rec_reset=True, ext=[140, 158], expire=280, observed=120.0, tele=18, case="C1",
         log="run01.log", ok_after=5),
    dict(rid="20261222-RUN2", group="batch", sah="tidak", k=1, s=600, confirm=10, block=36, reset_at=None, noise_at=1,
         recover=52, rec_reset=False, ext=[150], expire=260, observed=112.0, tele=14, case="C2",
         log="run02.log", ok_after=0),
    dict(rid="20261222-PILOT", group="pilot", sah="ya", k=None, s=-4000, confirm=12, block=36, reset_at=None,
         noise_at=None, recover=50, rec_reset=False, ext=[], expire=260, observed=125.0, tele=14, case="CP",
         log=None, ok_after=0),
]
FALSE_CONF_IDX = 1300
GRID = range(-4200, 1601)


def check(cond, msg):
    print(("LULUS  " if cond else "GAGAL  ") + msg)
    if not cond:
        FAIL.append(msg)


def ts(i):
    return T0 + i / 2.0


def iso(t):
    return datetime.fromtimestamp(t, TZ).isoformat(timespec="milliseconds")


def ev(i, name, case=None, **kw):
    d = {"producer": "garda-iot", "schema_version": 2, "timestamp": iso(ts(i)), "timestamp_unix": ts(i),
         "event_type": "system_event", "event_name": name, "case_id": case}
    d.update(kw)
    return d


def build(tmp):
    events, tel, phase = [], [], []
    for r in RUNS:
        s = r["s"]
        events += [ev(s, "LABEL_CHANGED", label="dos", run_id=r["rid"]),
                   ev(s + 160, "LABEL_CHANGED", label="normal", run_id=r["rid"]),
                   ev(s + r["confirm"], "DOS_CONFIRMED", r["case"], xai_reason="packet_rate tinggi"),
                   ev(s + r["block"], "AUTO_BLOCK", r["case"], offender_strike=1, block_duration_seconds=60),
                   ev(s + r["tele"], "TELEGRAM_ALERT_SENT", r["case"], attempts=1, delivery_latency_seconds=1.0),
                   ev(s + r["tele"] + 4, "TELEGRAM_FOLLOWUP_SENT", r["case"], delivery_latency_seconds=0.5),
                   ev(s + r["recover"], "RECOVERY_COMPLETE", r["case"]),
                   ev(s + r["expire"], "BLOCK_EXPIRED", r["case"], observed_block_duration_seconds=r["observed"])]
        events += [ev(s + x, "BLOCK_EXTENDED", r["case"], consecutive_samples=2) for x in r["ext"]]
    events.append(ev(FALSE_CONF_IDX, "DOS_CONFIRMED", "CX"))
    events.sort(key=lambda d: d["timestamp_unix"])

    k = 0
    expected_fp = 0
    b_lo, b_hi = -1200, 600 + 160 + 600   # mulai batch - 600 s, selesai batch + 300 s (indeks)
    for i in GRID:
        run = next((r for r in RUNS if r["s"] <= i < r["s"] + 160), None)
        blk = next((r for r in RUNS if r["s"] + r["block"] <= i < r["s"] + r["expire"]), None)
        near = any(r["s"] - 40 <= i <= r["s"] + r["expire"] + 40 for r in RUNS)
        pps, ml, rec = 1.8, "normal", 0
        if run and not blk:
            rel = i - run["s"]
            if run["noise_at"] is not None and rel == run["noise_at"]:
                ml = "dos"
            elif rel >= 2 and rel != run["reset_at"]:
                pps, ml = 100.0, "dos"
            elif rel == run["reset_at"]:
                pps = 3.0
        elif blk:
            pps = 1.5
            n = i - (blk["s"] + blk["block"])
            if i <= blk["s"] + blk["recover"]:
                rec = (n if n < 3 else (0 if n == 3 else n - 3)) if blk["rec_reset"] else n
        elif not near and i % 10 == 3:
            ml = "dos"
        k = k + 1 if ml == "dos" else 0
        label = "dos" if run else "normal"
        phase_name = {(False, False): "normal", (True, False): "attack_pre_mitigation",
                      (True, True): "attack_mitigated", (False, True): "post_attack_blocked"}[(bool(run), bool(blk))]
        if phase_name == "normal" and ml == "dos" and b_lo <= i <= b_hi:
            expected_fp += 1
        row = {"timestamp": iso(ts(i)), "timestamp_unix": ts(i), "label": label, "run_id": run["rid"] if run else None,
               "packet_rate_pps": pps, "rf_prediction": ml, "xgb_prediction": ml, "attack_counter": k,
               "recovery_counter": rec, "block_active": bool(blk), "final_state": "X", "interval_ms": 500,
               "rtt_ms": 18, "jitter_ms": 2, "communication_loss": 0.0, "esp32_cpu_load": 80.0 if pps > 5 else 0.0,
               "flow_pps": pps if pps > 5 else 0.0, "dropped_pps": 0.0}
        tel.append(row)
        phase.append({"timestamp_unix": ts(i), "run_id": row["run_id"] or "", "label": label, "phase": phase_name,
                      "rf_prediction": ml, "xgb_prediction": ml, "packet_rate_pps": pps,
                      "delivered_pps": pps if pps > 5 else 0.0, "attack_counter": k})

    d = os.path.join(tmp, "data")
    os.makedirs(os.path.join(d, "batch"))
    os.makedirs(os.path.join(d, "runs"))
    with open(os.path.join(d, "events.jsonl"), "w", encoding="utf-8") as f:
        f.writelines(json.dumps(x) + "\n" for x in events)
    with open(os.path.join(d, "telemetry.jsonl"), "w", encoding="utf-8") as f:
        f.writelines(json.dumps(x) + "\n" for x in tel)
    with open(os.path.join(d, "phase_rows.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(phase[0].keys()))
        w.writeheader()
        w.writerows(phase)
    with open(os.path.join(d, "batch", "summary.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["no", "run_id", "sah", "k_saat_mulai", "tenang_sebelum_s", "log"])
        w.writeheader()
        for n, r in enumerate([r for r in RUNS if r["group"] == "batch"], 1):
            w.writerow({"no": n, "run_id": r["rid"], "sah": r["sah"], "k_saat_mulai": r["k"],
                        "tenang_sebelum_s": 70, "log": r["log"]})
    for r in RUNS:
        block_s = r["block"] / 2.0
        ok_final = int(85 * block_s) + r["ok_after"]
        with open(os.path.join(d, "runs", f"{r['rid']}.json"), "w", encoding="utf-8") as f:
            json.dump({"requests_ok": ok_final, "requests_failed": 1100, "rps_effective": 35.0,
                       "latency_ms_avg": 44.0, "labelled": True}, f)
        if r["log"]:
            with open(os.path.join(d, "batch", r["log"]), "w", encoding="utf-8") as f:
                f.write("[INFO] mulai\n")
                for kk in range(1, 17):
                    t = 5 * kk
                    ok = int(85 * min(t, block_s)) + (r["ok_after"] if t >= block_s + 5 else 0)
                    fail = 10 * kk
                    hh = datetime.fromtimestamp(ts(r["s"]) + t, TZ).strftime("%H:%M:%S")
                    f.write(f"[{hh}] [MONITOR] SERANG | Total: {ok + fail} | Sukses: {ok} | Gagal: {fail} | "
                            f"RPS: 80.0 | Latency: 40.0ms\n")
    with open(os.path.join(d, "wazuh.jsonl"), "w", encoding="utf-8") as f:
        for r, rule, dt, mitre in [(RUNS[0], "100100", 1, None), (RUNS[0], "100102", 1.2, {"id": ["T1499.002"]}),
                                   (RUNS[1], "100127", 4, {"id": ["T1499.002"]})]:
            t = ts(r["s"] + r["confirm"]) + dt / 2.0
            stamp = datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"
            f.write(json.dumps({"timestamp": stamp, "rule": {"id": rule, "level": 12, "mitre": mitre},
                                "data": {"case_id": r["case"]}}) + "\n")
    return d, expected_fp


def sha(path):
    h = hashlib.sha256()
    for root, _, files in sorted(os.walk(path)):
        for n in sorted(files):
            with open(os.path.join(root, n), "rb") as f:
                h.update(n.encode() + f.read())
    return h.hexdigest()


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "src-pi", "garda-fase1", "analysis")
    spec = importlib.util.spec_from_file_location("gba", os.path.join(src, "garda_batch_audit.py"))
    gba = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gba)

    # Fungsi statistik.
    d = gba.describe([1, 2, 3, 4, 5])
    check(d["n"] == 5 and d["mean"] == 3 and d["median"] == 3 and abs(d["sd"] - 1.581) < 0.001
          and abs(d["ci95_low"] - 1.037) < 0.002 and abs(d["ci95_high"] - 4.963) < 0.002, "describe: CI 95 % t (df 4)")
    check(gba.describe([None, 7.0]) == {"n": 1, "mean": 7.0, "median": 7.0, "min": 7.0, "max": 7.0},
          "describe: n=1 tanpa SD/CI, None diabaikan")
    p, lo, hi = gba.wilson(0, 100)
    check(p == 0 and lo == 0.0 and 0.036 < hi < 0.038, "wilson: 0/100 batas bawah 0, atas ~0,037")
    p, lo, hi = gba.wilson(37, 40)
    check(lo < 0.925 < hi and hi <= 1.0, "wilson: 37/40 interval mengapit proporsi")
    mon = [(100.0, 0, 0, 0), (105.0, 0, 5, 0), (110.0, 0, 9, 0)]
    check(gba.first_monitor_after(mon, 105.0)[2] == 5 and gba.first_monitor_after(mon, 105.4)[2] == 9
          and gba.first_monitor_after(mon, 111) is None, "first_monitor_after: baris pertama >= t")

    tmp = tempfile.mkdtemp(prefix="gba-")
    try:
        data, expected_fp = build(tmp)
        before = sha(data)
        out = os.path.join(tmp, "out")
        args = ["--batch-dir", os.path.join(data, "batch"), "--events", os.path.join(data, "events.jsonl"),
                "--telemetry", os.path.join(data, "telemetry.jsonl"), "--phase-rows", os.path.join(data, "phase_rows.csv"),
                "--runs-dir", os.path.join(data, "runs"), "--alerts", os.path.join(data, "wazuh.jsonl"),
                "--pilot", "20261222-PILOT", "--out", out, "--xlsx"]
        check(gba.main(args) == 0, "main selesai tanpa galat")
        check(sha(data) == before, "data masukan tidak berubah (hanya baca)")
        try:
            gba.main(args)
            check(False, "folder keluaran tidak kosong ditolak")
        except SystemExit:
            check(True, "folder keluaran tidak kosong ditolak")

        rows = {r["run_id"]: r for r in csv.DictReader(open(os.path.join(out, "per_run.csv"), encoding="utf-8-sig"))}
        r1, r2, rp = rows["20261222-RUN1"], rows["20261222-RUN2"], rows["20261222-PILOT"]
        f = lambda r, k: float(r[k]) if r.get(k) not in (None, "") else None
        check(r1["no"] == "1" and r2["no"] == "2" and rp["no"] == "P1", "nomor run batch dan pilot")
        check(f(r1, "trafik_pertama_s") == 1.0 and f(r1, "ml_dos_pertama_s") == 1.0 and r1["ml_dos_sebelum_trafik"] == "tidak",
              "run 1: trafik dan ML pertama di 1,0 s")
        check(f(r1, "terkonfirmasi_s") == 8.0 and f(r1, "konfirmasi_dari_trafik_s") == 7.0, "run 1: konfirmasi 8,0 s (7,0 s dari trafik)")
        check(f(r1, "reset_k_saat_serangan") == 1, "run 1: K kembali ke 0 sekali di tengah serangan")
        check(f(r1, "auto_block_s") == 20.0 and f(r1, "blokir_setelah_konfirmasi_s") == 12.0, "run 1: blokir 20,0 s, 12,0 s setelah konfirmasi")
        check(f(r1, "telegram_s") == 9.0 and f(r1, "telegram_latensi_s") == 1.0 and r1["telegram_followup"] == "1",
              "run 1: Telegram 9,0 s, latensi 1,0 s, 1 follow-up")
        check(f(r1, "ids_pulih_s") == 30.0 and f(r1, "pulih_setelah_blokir_s") == 10.0 and f(r1, "reset_pemulihan") == 1,
              "run 1: pulih 30,0 s (10,0 s setelah blokir), pemulihan terputus sekali")
        check(f(r1, "durasi_blokir_s") == 120.0 and f(r1, "blokir_berakhir_setelah_serangan_s") == 60.0
              and r1["perpanjangan"] == "2" and r1["perpanjangan_setelah_serangan"] == "0",
              "run 1: blokir 120 s, berakhir 60 s setelah serangan, 2 perpanjangan selama serangan")
        check(f(r1, "request_lolos_sebelum_blokir") == 1700 and f(r1, "request_lolos_setelah_blokir") == 5
              and f(r1, "laju_sukses_sebelum_blokir_rps") == 85.0, "run 1: 1700 lolos sebelum blokir, 5 sesudah, 85 req/s")
        check(f(r1, "esp32_cpu_median_serangan") == 80.0 and f(r1, "esp32_cpu_median_setelah_blokir") == 0.0
              and f(r1, "esp32_normal_s") == 20.0, "run 1: CPU ESP32 80 % saat serangan, 0 % setelah blokir")
        check(r1["sampel_run"] == "161" and r1["jeda_lebih_2s"] == "0" and f(r1, "jeda_maks_telemetri_s") == 0.5,
              "run 1: 161 sampel, tidak ada jeda telemetri")
        check(f(r1, "wazuh_setelah_konfirmasi_s") == 0.5 and r1["wazuh_rule"] == "100100x1 100102x1"
              and r1["wazuh_mitre_t1499_002"] == "ya", "run 1: Wazuh 0,5 s setelah konfirmasi, MITRE T1499.002")
        check(f(r2, "ml_dos_pertama_s") == 0.5 and f(r2, "trafik_pertama_s") == 1.0 and r2["ml_dos_sebelum_trafik"] == "ya",
              "run 2: noise ML sebelum trafik terdeteksi")
        check(f(r2, "terkonfirmasi_s") == 5.0 and f(r2, "konfirmasi_dari_trafik_s") == 4.0 and f(r2, "reset_k_saat_serangan") == 0,
              "run 2: konfirmasi 5,0 s (4,0 dari trafik), tanpa reset")
        check(f(r2, "request_lolos_sebelum_blokir") == 1530 and f(r2, "request_lolos_setelah_blokir") == 0,
              "run 2: 1530 lolos sebelum blokir, 0 sesudah")
        check(f(r2, "wazuh_setelah_konfirmasi_s") == 2.0 and r2["wazuh_rule"] == "100127x1", "run 2: hanya 100127 (2,0 s)")
        check(rp["log_monitor"] == "tidak ada" and rp.get("request_lolos_sebelum_blokir", "") == ""
              and f(rp, "durasi_blokir_s") == 125.0 and rp["wazuh_rule"] == "", "pilot: tanpa log monitor dan tanpa alert")

        stats = json.load(open(os.path.join(out, "summary.json"), encoding="utf-8"))
        st = stats["stats"]
        check(st["batch_sah"]["terkonfirmasi_s"]["n"] == 1 and st["batch_semua"]["terkonfirmasi_s"]["mean"] == 6.5
              and st["pilot"]["terkonfirmasi_s"]["n"] == 1, "statistik: kelompok sah / semua / pilot terpisah")
        sem = st["batch_semua"]["terkonfirmasi_s"]
        check(abs(sem["sd"] - 2.121) < 0.001 and abs(sem["ci95_low"] - (-12.559)) < 0.01 and abs(sem["ci95_high"] - 25.559) < 0.01,
              "statistik: SD 2,121 dan CI 95 % n=2 (t=12,706)")
        ml = {(x["model"]): x for x in stats["ml"]["batch_sah"]}
        mla = {(x["model"]): x for x in stats["ml"]["batch_semua"]}
        both = "RF dan XGB (dipakai IDS)"
        check(ml[both]["n_sampel_serangan"] == 40 and ml[both]["tp"] == 37, "ML sah: 37/40 sampel serangan terdeteksi")
        check(mla[both]["n_sampel_serangan"] == 76 and mla[both]["tp"] == 72 and mla["packet_rate > 5 (pembanding)"]["tp"] == 71,
              "ML semua: 72/76 (noise run 2 ikut dihitung), pembanding 71/76")
        check(ml[both]["fp"] == expected_fp and ml["packet_rate > 5 (pembanding)"]["fp"] == 0 and expected_fp > 0,
              f"FPR: {expected_fp} sampel noise di periode normal, pembanding 0")
        sysd = stats["sistem"]
        check(sysd["konfirmasi_palsu"] == 1 and sysd["batas_atas_alarm_palsu_per_jam_95"] is None,
              "sistem: konfirmasi palsu di periode normal terhitung")

        with zipfile.ZipFile(os.path.join(out, "audit_batch.xlsx")) as z:
            names = z.namelist()
            for n in names:
                if n.endswith(".xml") or n.endswith(".rels"):
                    ET.fromstring(z.read(n))
            wb = z.read("xl/workbook.xml").decode()
            s1 = z.read("xl/worksheets/sheet1.xml").decode()
        check(all(f'name="{n}"' in wb for n in ("per_run", "statistik", "ml_per_sampel", "sistem"))
              and "20261222-RUN1" in s1 and "<v>1700</v>" in s1, "xlsx: 4 sheet, XML valid, angka tersimpan sebagai angka")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SEMUA LULUS" if not FAIL else f"{len(FAIL)} GAGAL")
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
