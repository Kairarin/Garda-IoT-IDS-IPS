#!/usr/bin/env python3
"""Uji garda_phase_split.py dengan data buatan (tidak menyentuh data asli).

Skenario meniru 2 run 22-12-2026:
  run A: jalur ambang (blokir 60 dtk setelah 20 sampel), blokir diperpanjang
         oleh lonjakan paket setelah serangan berhenti (retransmisi TCP);
  run B: jalur memori pelaku berulang (ips_counter=1, 600 dtk, pelanggaran ke-2).
Pemakaian: python test_phase_split.py <folder berisi garda_phase_split.py>
"""
import csv
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=7))
T = 1797908400.0
FAIL = []


def check(cond, msg):
    print(("LULUS  " if cond else "GAGAL  ") + msg)
    if not cond:
        FAIL.append(msg)


def iso(t):
    return datetime.fromtimestamp(t, TZ).isoformat(timespec="milliseconds")


def ev(t, name, case=None, **kw):
    d = {"producer": "garda-iot", "schema_version": 2, "timestamp": iso(t), "timestamp_unix": round(t, 3),
         "event_type": "system_event", "event_name": name, "case_id": case}
    d.update(kw)
    return d


def build(tmp, with_block_field=True, with_run_c=False):
    tel, evs = [], []
    A0, A1, A_BLK, A_EXP = T, T + 80.9, T + 17.0, T + 158.5
    B0, B1, B_BLK, B_EXP = T + 180.0, T + 260.3, T + 186.3, T + 939.0
    C0, C1 = (T + 500.0, T + 580.9) if with_run_c else (None, None)   # run C saat blokir B masih aktif
    t = T - 700.0
    i = 0
    while t < T + 960.0:
        in_a = A0 <= t <= A1
        in_b = B0 <= t <= B1
        in_c = with_run_c and C0 <= t <= C1
        label = "dos" if (in_a or in_b or in_c) else "normal"
        blocked = (A_BLK <= t < A_EXP) or (B_BLK <= t < B_EXP)
        pps, rf, xgb, drop = 1.8, "normal", "normal", 0.0
        if label == "normal" and not blocked and i % 10 == 0:
            rf = xgb = "dos"                       # noise: FPR 10 %
        if in_a or in_b or in_c:
            start = A0 if in_a else (B0 if in_b else C0)
            if t - start < 1.0:
                pps = 2.0                          # onset: belum terdeteksi
            elif not blocked:
                pps, rf, xgb = 80.0, "dos", "dos"
            else:
                drop = 14.8
                if i % 5 == 0:
                    rf = xgb = "dos"
        if A1 + 15.0 <= t <= A1 + 16.5 or B1 + 78.0 <= t <= B1 + 79.5:
            drop = 5.91                            # retransmisi setelah berhenti
        row = {"producer": "garda-iot", "schema_version": 2, "timestamp": iso(t), "timestamp_unix": round(t, 3),
               "event_type": "telemetry", "case_id": None, "device_id": "ESP32-IDS-01", "src_ip": "unknown",
               "interval_ms": 650, "rtt_ms": 19, "jitter_ms": 2, "packet_rate_pps": pps,
               "rf_prediction": rf, "xgb_prediction": xgb,
               "temporary_status": "DOS INDICATED" if rf == xgb == "dos" else "NORMAL",
               "final_state": "NORMAL", "attack_counter": 0, "attack_threshold": 10,
               "ips_counter": 0, "ips_threshold": 20, "flow_pps": drop if blocked else (pps if pps > 5 else 0.0),
               "dropped_pps": drop if blocked else 0.0, "label": label}
        if with_block_field:
            row["block_active"] = blocked
        tel.append(row)
        t += 0.5
        i += 1
    evs += [
        ev(A0, "LABEL_CHANGED", label="dos", previous_label="normal", run_id="RUN-A", scenario="flood-15t-10ms"),
        ev(T + 6.0, "DOS_CONFIRMED", "C1", src_ip="10.200.0.2", attack_counter=10,
           xai_reason="packet_rate 86.5pps (normal 1.8, x48) 97%", xai_top_feature="packet_rate"),
        ev(T + 7.4, "TELEGRAM_ALERT_SENT", "C1", delivery_latency_seconds=0.99),
        ev(A_BLK, "AUTO_BLOCK", "C1", result="SUCCESS", block_duration_seconds=60, ips_counter=20,
           offender_strike=1, escalated=False, next_block_seconds=600),
        ev(T + 21.7, "RECOVERY_COMPLETE", "C1"),
        ev(T + 27.1, "BLOCK_EXTENDED", "C1", dropped_pps=14.78, block_age_seconds=10.1, new_timeout_seconds=60),
        ev(T + 57.7, "BLOCK_EXTENDED", "C1", dropped_pps=14.79, block_age_seconds=40.7, new_timeout_seconds=60),
        ev(A1, "LABEL_CHANGED", label="normal", previous_label="dos", run_id="RUN-A"),
        ev(A1 + 15.6, "BLOCK_EXTENDED", "C1", dropped_pps=5.91, block_age_seconds=79.5, new_timeout_seconds=60),
        ev(A_EXP, "BLOCK_EXPIRED", "C1", reason="nftables_timeout_elapsed", observed_block_duration_seconds=141.5),
        ev(B0, "LABEL_CHANGED", label="dos", previous_label="normal", run_id="RUN-B", scenario="flood-15t-10ms"),
        ev(T + 186.2, "DOS_CONFIRMED", "C2", src_ip="10.200.0.2", attack_counter=10,
           xai_reason="packet_rate 85.4pps (normal 1.8, x47) 94%", xai_top_feature="packet_rate"),
        ev(B_BLK, "AUTO_BLOCK", "C2", result="SUCCESS", block_duration_seconds=600, ips_counter=1,
           offender_strike=2, escalated=True, next_block_seconds=3600),
        ev(T + 187.4, "TELEGRAM_ALERT_SENT", "C2", delivery_latency_seconds=0.86),
        ev(T + 190.1, "RECOVERY_COMPLETE", "C2"),
        ev(B1, "LABEL_CHANGED", label="normal", previous_label="dos", run_id="RUN-B"),
        ev(B1 + 78.5, "BLOCK_EXTENDED", "C2", dropped_pps=5.91, block_age_seconds=152.5, new_timeout_seconds=600),
        ev(B_EXP, "BLOCK_EXPIRED", "C2", reason="nftables_timeout_elapsed", observed_block_duration_seconds=752.7),
        ev(T + 300.0, "STATE_TRANSITION", "C9", from_state="NORMAL", to_state="UNDER MONITORING"),
    ]
    if with_run_c:
        evs += [
            ev(C0, "LABEL_CHANGED", label="dos", previous_label="normal", run_id="RUN-C", scenario="flood-15t-10ms"),
            ev(C0 + 10.0, "BLOCK_EXTENDED", "C2", dropped_pps=14.8, block_age_seconds=323.7, new_timeout_seconds=600),
            ev(C0 + 40.0, "BLOCK_EXTENDED", "C2", dropped_pps=14.8, block_age_seconds=353.7, new_timeout_seconds=600),
            ev(C1, "LABEL_CHANGED", label="normal", previous_label="dos", run_id="RUN-C"),
        ]
    evs.sort(key=lambda e: e["timestamp_unix"])
    data = os.path.join(tmp, "data")
    os.makedirs(data, exist_ok=True)
    with open(os.path.join(data, "telemetry.jsonl"), "w", encoding="utf-8") as f:
        for r in tel:
            f.write(json.dumps(r) + "\n")
    with open(os.path.join(data, "events.jsonl"), "w", encoding="utf-8") as f:
        for e in evs:
            f.write(json.dumps(e) + "\n")
    with open(os.path.join(data, "dataset.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["timestamp_unix", "interval_ms", "rtt_ms", "jitter_ms", "packet_rate", "label_aktual",
                    "prediksi_rf", "prediksi_xgb", "final_status"])
        for r in tel:
            w.writerow([f"{r['timestamp_unix']:.3f}", r["interval_ms"], r["rtt_ms"], r["jitter_ms"],
                        r["packet_rate_pps"], r["label"], r["rf_prediction"], r["xgb_prediction"], r["final_state"]])
    return data, tel


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    tool_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "analysis")
    spec = importlib.util.spec_from_file_location("gps", os.path.join(tool_dir, "garda_phase_split.py"))
    gps = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gps)
    tmp = tempfile.mkdtemp(prefix="garda_phase_test_")
    try:
        data, tel = build(tmp)
        files = [os.path.join(data, n) for n in ("telemetry.jsonl", "events.jsonl", "dataset.csv")]
        before = {p: sha(p) for p in files}
        out = os.path.join(tmp, "out1")
        rc = gps.main(["--telemetry", files[0], "--events", files[1], "--csv", files[2],
                       "--baseline-minutes", "10", "--out", out])
        check(rc == 0, "skrip selesai tanpa error")
        check(all(sha(p) == before[p] for p in files), "file masukan tidak berubah (hash sama)")
        for n in ("phase_rows.csv", "dataset_with_phase.csv", "runs_summary.json", "runs_summary.md"):
            check(os.path.isfile(os.path.join(out, n)), f"keluaran {n} ada")
        res = json.load(open(os.path.join(out, "runs_summary.json"), encoding="utf-8"))
        runs = {r["run_id"]: r for r in res["runs"]}
        check(set(runs) == {"RUN-A", "RUN-B"}, "dua run ditemukan dari LABEL_CHANGED")
        a, b = runs["RUN-A"], runs["RUN-B"]

        def rows_between(t0, t1, pred=lambda r: True):
            return [r for r in tel if t0 <= r["timestamp_unix"] <= t1 and pred(r)]
        a_dos = rows_between(T, T + 80.9, lambda r: r["label"] == "dos")
        a_pre = [r for r in a_dos if not r["block_active"]]
        a_det = [r for r in a_pre if r["rf_prediction"] == r["xgb_prediction"] == "dos"]
        check(a["metrics"]["dos_rows"] == len(a_dos), f"run A baris dos = {len(a_dos)}")
        check(a["rows"]["attack_pre_mitigation"]["n"] == len(a_pre), f"run A sebelum blokir = {len(a_pre)}")
        check(a["metrics"]["recall_pre_both"] == round(len(a_det) / len(a_pre), 4), "run A recall sebelum blokir benar")
        check(a["metrics"]["naive_recall_all_dos_rows_both"] < a["metrics"]["recall_pre_both"],
              "recall label mentah lebih rendah dari recall sebelum blokir")
        check(len(a["metrics"]["missed_pre_rows"]) == 2 and all(m["t_rel_s"] < 1.0 for m in a["metrics"]["missed_pre_rows"]),
              "sampel yang lolos hanya 2 sampel onset (< 1 dtk)")
        check(a["auto_block"]["path"] == "threshold" and a["auto_block"]["t_rel_s"] == 17.0, "run A jalur ambang, blokir +17 dtk")
        check(a["confirmed"]["t_rel_s"] == 6.0 and a["telegram_alert"]["t_rel_s"] == 7.4, "run A konfirmasi +6,0 dan Telegram +7,4")
        check(a["recovery_complete_t_rel_s"] == 21.7, "run A NORMAL +21,7")
        check(a["post_attack_extensions"] == 1, "run A: 1 perpanjangan setelah serangan berhenti")
        check(len(a["post_attack_drop_bursts"]) == 1 and abs(a["post_attack_drop_bursts"][0]["block_age_s"] - 79.0) < 1.0,
              "run A: lonjakan paket dibuang di umur blokir ~79 dtk")
        check(a["block_end"]["observed_block_duration_seconds"] == 141.5, "run A durasi blokir teramati 141,5 dtk")
        check(any("retransmisi TCP" in n for n in a["notes"]), "run A catatan retransmisi TCP")
        check(b["auto_block"]["path"] == "repeat_memory" and b["auto_block"]["offender_strike"] == 2.0
              and b["auto_block"]["block_duration_seconds"] == 600.0, "run B jalur memori pelaku, 600 dtk, ke-2")
        check(any("memori pelaku berulang" in n for n in b["notes"]), "run B catatan jalur memori")
        check(b["metrics"]["share_dos_rows_mitigated"] > 0.9 and any("jangan dipakai" in n for n in b["notes"]),
              "run B: >90% baris dos saat blokir + catatan")
        check(a["head_start"] is False and b["head_start"] is False, "tidak ada curi start")
        check(a["metrics"]["baseline_fpr_both"] is not None and abs(a["metrics"]["baseline_fpr_both"] - 0.10) < 0.01,
              "FPR baseline ~10%")
        b_base_exp = sum(1 for r in tel if T + 180.0 - 600.0 <= r["timestamp_unix"] < T + 180.0
                         and r["label"] == "normal" and not r["block_active"])
        check(b["rows"]["baseline_normal"]["n"] == b_base_exp, f"baseline run B = {b_base_exp} sampel normal tanpa blokir (baris run A tidak ikut)")
        # phase_rows vs dataset_with_phase
        pr = list(csv.DictReader(open(os.path.join(out, "phase_rows.csv"), encoding="utf-8")))
        dp = list(csv.DictReader(open(os.path.join(out, "dataset_with_phase.csv"), encoding="utf-8")))
        n_win = res["window"]["telemetry_rows"]
        exp_win = sum(1 for r in tel if T - 605.0 <= r["timestamp_unix"] <= T + 944.0)
        check(n_win == exp_win, f"jendela analisis = {exp_win} sampel (baseline 10 mnt s/d akhir blokir + 5 dtk)")
        check(len(pr) == len(dp) == n_win, f"jumlah baris keluaran = {n_win}")
        check(all(x["phase"] == y["phase"] for x, y in zip(pr, dp)), "fase CSV dataset = fase telemetri")
        check(all(y["phase_source"] == "telemetry" for y in dp), "semua baris CSV cocok dengan telemetri")
        post = [x for x in pr if x["phase"] == "post_attack_blocked"]
        check(post and all(x["run_id"] in ("RUN-A", "RUN-B") for x in post), "baris setelah serangan (blokir aktif) dikaitkan ke run")
        check(all(x["use_for"] == "ips_only" for x in pr if x["phase"] in ("attack_mitigated", "post_attack_blocked")),
              "fase termitigasi ditandai ips_only")
        md = open(os.path.join(out, "runs_summary.md"), encoding="utf-8").read()
        check("RUN-A" in md and "repeat_memory" in md and "Definisi fase" in md, "ringkasan markdown lengkap")
        # tidak menimpa / folder tidak kosong
        try:
            gps.main(["--telemetry", files[0], "--events", files[1], "--out", out])
            check(False, "folder keluaran yang tidak kosong ditolak")
        except SystemExit as e:
            check("tidak kosong" in str(e), "folder keluaran yang tidak kosong ditolak")
        try:
            gps.main(["--telemetry", files[0], "--events", files[1], "--out", data])
            check(False, "folder data masukan ditolak sebagai keluaran")
        except SystemExit as e:
            check("TOLAK" in str(e), "folder data masukan ditolak sebagai keluaran")
        if os.name == "posix":
            try:
                gps.main(["--telemetry", files[0], "--events", files[1], "--out", "/var/log/garda-iot/x-test-tidak-dibuat"])
                check(False, "folder sistem ditolak")
            except SystemExit as e:
                check("area sistem" in str(e) and not os.path.exists("/var/log/garda-iot/x-test-tidak-dibuat"),
                      "folder sistem /var/log ditolak dan tidak dibuat")
        # --run memilih satu run
        out2 = os.path.join(tmp, "out2")
        gps.main(["--telemetry", files[0], "--events", files[1], "--run", "RUN-B", "--out", out2])
        r2 = json.load(open(os.path.join(out2, "runs_summary.json"), encoding="utf-8"))
        check([r["run_id"] for r in r2["runs"]] == ["RUN-B"], "--run hanya menganalisis run yang diminta")
        # Data lama tanpa block_active: fase dari interval event.
        tmp2 = os.path.join(tmp, "old")
        data2, tel2 = build(tmp2, with_block_field=False)
        out3 = os.path.join(tmp, "out3")
        gps.main(["--telemetry", os.path.join(data2, "telemetry.jsonl"), "--events", os.path.join(data2, "events.jsonl"),
                  "--out", out3])
        r3 = json.load(open(os.path.join(out3, "runs_summary.json"), encoding="utf-8"))
        pr3 = list(csv.DictReader(open(os.path.join(out3, "phase_rows.csv"), encoding="utf-8")))
        same = sum(1 for x, y in zip(pr, pr3) if x["phase"] == y["phase"])
        check(r3["window"]["block_source"]["events"] == r3["window"]["telemetry_rows"] and
              r3["window"]["block_source"]["telemetry"] == 0, "tanpa block_active: semua status dari event")
        check(same >= len(pr) - 4, f"fase dari event = fase dari telemetri (beda {len(pr) - same} sampel di tepi)")
        r3a = {r["run_id"]: r for r in r3["runs"]}
        check(r3a["RUN-B"]["auto_block"]["path"] == "repeat_memory", "data lama: jalur blokir tetap terbaca")
        # Run C dimulai saat blokir run B masih aktif (pola 22-12-2026 10:47-10:57).
        tmp4 = os.path.join(tmp, "overlap")
        data4, _ = build(tmp4, with_run_c=True)
        out4 = os.path.join(tmp, "out4")
        gps.main(["--telemetry", os.path.join(data4, "telemetry.jsonl"), "--events", os.path.join(data4, "events.jsonl"),
                  "--out", out4])
        r4 = {r["run_id"]: r for r in json.load(open(os.path.join(out4, "runs_summary.json"), encoding="utf-8"))["runs"]}
        check(set(r4) == {"RUN-A", "RUN-B", "RUN-C"}, "tumpang tindih: tiga run ditemukan")
        check(r4["RUN-B"]["post_attack_extensions"] == 1 and len(r4["RUN-B"]["post_attack_drop_bursts"]) == 1,
              "run B: perpanjangan karena run C tidak dihitung sebagai retransmisi run B")
        check(any("Run berikutnya (RUN-C)" in n for n in r4["RUN-B"]["notes"]), "run B: catatan run berikutnya mulai saat blokir aktif")
        check(r4["RUN-C"]["started_while_blocked"] is True and r4["RUN-C"]["confirmed"] is None
              and len(r4["RUN-C"]["block_extended_events"]) == 2 and r4["RUN-C"]["post_attack_extensions"] == 0,
              "run C: mulai saat diblokir, 2 perpanjangan selama serangannya sendiri")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("SEMUA LULUS" if not FAIL else f"{len(FAIL)} GAGAL")
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
