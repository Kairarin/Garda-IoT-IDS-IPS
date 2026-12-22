#!/usr/bin/env python3
"""GARDA-IoT · ablasi offline dari telemetri yang sudah terekam (hanya membaca).

Memutar ulang keputusan per sampel yang SUDAH tercatat (prediksi RF/XGB,
packet_rate, flow nftables) melalui tiruan lapisan stateful server.py
(mode "consecutive": K sampel DoS berturut-turut, gerbang bukti trafik,
counter IPS), lalu membandingkan varian:

  detektor : ML-AND (sistem), RF saja, XGB saja, ML-OR, packet_rate > 5,
             flow nftables >= 5 pps (jaringan saja)
  K        : 1, 3, 5, 10, 15, 20 sampel
  gerbang  : mati / hidup (flow >= 5 pps dalam 10 detik terakhir)
  IPS      : ambang 10 / 20 sampel setelah konfirmasi

Keluaran per varian:
  - alarm palsu tingkat sistem (konfirmasi DoS di periode normal bersih) per 24 jam
  - deteksi per run serangan: terdeteksi / terlewat / tidak terukur, waktu deteksi
  - waktu blokir (ambang IPS) bila masih di dalam data sebelum mitigasi nyata
  - metrik per sampel (FPR di normal bersih, recall di serangan sebelum mitigasi)

Validasi: varian yang sama dengan konfigurasi live (ML-AND, K=10, gerbang
sesuai waktu pemasangan, IPS 20) dibandingkan dengan DOS_CONFIRMED/AUTO_BLOCK
nyata di events.jsonl.

Batasan yang harus ditulis di paper:
  - prediksi ML direkam satu kali; ablasi tidak melatih ulang model.
  - setelah blokir nyata, fitur terlihat normal (serangan dibuang), jadi waktu
    deteksi yang butuh sampel setelah blokir nyata ditandai "tidak terukur".
  - packet_rate di firmware sekarang diberi derau acak 0,1-3,5; FPR 0 % aturan
    packet_rate > 5 sebagian karena derau itu selalu di bawah 5.

Pemakaian:
  python3 garda_ablation.py <folder berisi telemetry.jsonl + events.jsonl> <folder keluaran>
"""
from __future__ import annotations

import csv
import json
import os
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=7))
GAP_RESET_S = 30.0          # jeda lebih lama = server restart / data hilang -> state direset
PRE_RUN_S = 30.0            # zona tidak bersih sebelum serangan
POST_RUN_S = 180.0          # zona tidak bersih setelah serangan (retransmisi TCP, pemulihan)
FLOW_MIN = 5.0
FLOW_FRESH = 10.0
RECOVERY_R = 5
KS = [1, 3, 5, 10, 15, 20]
IPS_TS = [10, 20]


def fmt(t):
    return datetime.fromtimestamp(t, TZ).strftime("%Y-%m-%d %H:%M:%S")


def load(folder):
    tel = []
    with open(os.path.join(folder, "telemetry.jsonl"), "rb") as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("event_type") != "telemetry" or r.get("timestamp_unix") is None:
                continue
            tel.append(r)
    tel.sort(key=lambda r: r["timestamp_unix"])
    ev = []
    with open(os.path.join(folder, "events.jsonl"), "rb") as f:
        for line in f:
            try:
                ev.append(json.loads(line))
            except ValueError:
                pass
    ev.sort(key=lambda e: e.get("timestamp_unix") or 0)
    return tel, ev


def runs_from_events(ev):
    runs, open_ = [], {}
    for e in ev:
        if e.get("event_name") != "LABEL_CHANGED":
            continue
        rid = e.get("run_id") or "?"
        if e.get("label") == "dos":
            open_[rid] = e["timestamp_unix"]
        elif e.get("label") == "normal" and rid in open_:
            runs.append({"run_id": rid, "start": open_.pop(rid), "end": e["timestamp_unix"],
                         "scenario": e.get("scenario")})
    return runs


DETECTORS = {
    "ML-AND (sistem)": lambda r: r.get("rf_prediction") == "dos" and r.get("xgb_prediction") == "dos",
    "RF saja": lambda r: r.get("rf_prediction") == "dos",
    "XGB saja": lambda r: r.get("xgb_prediction") == "dos",
    "ML-OR": lambda r: r.get("rf_prediction") == "dos" or r.get("xgb_prediction") == "dos",
    "packet_rate > 5": lambda r: (r.get("packet_rate_pps") or 0) > 5,
    "flow nftables >= 5": lambda r: (r.get("flow_pps") or 0) >= FLOW_MIN,
}


def simulate(tel, det, K, gate):
    """Tiruan _update_ids_state_consecutive + gerbang. Mengembalikan daftar
    episode konfirmasi: (index sampel konfirmasi, index sampel ML pertama episode)."""
    state = "N"            # N, M (under monitoring), A (attack), R (recovery)
    cnt = rec = 0
    shown = False
    first = None
    last_flow = -1e18
    confirms = []          # (i_confirm, i_first)
    attack_idx = []        # index sampel dalam state serangan yang menambah IPS (per episode)
    prev_t = None
    cur_attack = None
    for i, r in enumerate(tel):
        t = r["timestamp_unix"]
        if prev_t is not None and t - prev_t > GAP_RESET_S:
            state, cnt, rec, shown, first, cur_attack = "N", 0, 0, False, None, None
        prev_t = t
        if (r.get("flow_pps") or 0) >= FLOW_MIN:
            last_flow = t
        gate_ok = (not gate) or (t - last_flow <= FLOW_FRESH)
        d = det(r)
        if not d:
            if state in ("N", "M"):
                state, cnt, first = "N", 0, None
                shown = False
            elif state == "A":
                state, rec = "R", 1
            elif state == "R":
                rec += 1
                if rec >= RECOVERY_R:
                    state, cnt, rec, shown, first, cur_attack = "N", 0, 0, False, None, None
            continue
        rec = 0
        if state == "N":
            state, cnt, first = "M", 1, i
        elif state == "M":
            cnt += 1
        elif state == "R":
            state = "A"
        if state == "M" and cnt >= K:
            if not shown and not gate_ok:
                continue                     # ditahan gerbang
            state, shown = "A", True
            cur_attack = [i]
            confirms.append((i, first, cur_attack))
            continue
        if state == "A" and cur_attack is not None:
            cur_attack.append(i)
    # K=1: sampel pertama langsung dicek
    return confirms


def main():
    src, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    tel, ev = load(src)
    ts = [r["timestamp_unix"] for r in tel]
    runs = runs_from_events(ev)

    # Blokir nyata pertama per run (fitur setelahnya = pasca-mitigasi).
    for run in runs:
        run["real_block"] = None
        run["real_confirm"] = None
        for e in ev:
            t = e.get("timestamp_unix") or 0
            if run["start"] <= t <= run["end"] + 5:
                if e.get("event_name") == "AUTO_BLOCK" and run["real_block"] is None:
                    run["real_block"] = t
                if e.get("event_name") == "DOS_CONFIRMED" and run["real_confirm"] is None:
                    run["real_confirm"] = t
        bl = [r["timestamp_unix"] for r in tel
              if run["start"] <= r["timestamp_unix"] <= run["end"] and r.get("block_active")]
        if bl and (run["real_block"] is None or bl[0] < run["real_block"]):
            run["real_block"] = bl[0]          # blokir yang masih aktif dari run sebelumnya
        run["mitigated_at"] = run["real_block"] if run["real_block"] is not None else run["end"]

    # Label per sampel: serangan (sebelum mitigasi), tidak bersih, normal bersih.
    def which_run(t):
        """Run yang memuat t: utamakan run yang sedang berlangsung (zona sesudah
        run sebelumnya bisa tumpang tindih dengan run berikutnya)."""
        for k, run in enumerate(runs):
            if run["start"] <= t <= run["end"]:
                return k
        for k, run in enumerate(runs):
            if run["start"] - PRE_RUN_S <= t <= run["end"] + POST_RUN_S:
                return k
        return None

    cls = ["clean"] * len(tel)
    run_of = {}
    for i, r in enumerate(tel):
        t = r["timestamp_unix"]
        k = which_run(t)
        if k is not None:
            run_of[i] = k
            run = runs[k]
            cls[i] = "attack_pre" if run["start"] <= t < run["mitigated_at"] else "dirty"
        elif r.get("label") == "dos":
            cls[i] = "dirty"

    # Durasi normal bersih (jumlah selang antar-sampel bersih < GAP_RESET_S).
    clean_s = 0.0
    for i in range(1, len(tel)):
        if cls[i] == "clean" and cls[i - 1] == "clean":
            dtv = ts[i] - ts[i - 1]
            if dtv <= GAP_RESET_S:
                clean_s += dtv
    clean_h = clean_s / 3600

    # Metrik per sampel.
    per_sample = []
    for name, det in DETECTORS.items():
        n_norm = sum(1 for i in range(len(tel)) if cls[i] == "clean")
        fp = sum(1 for i in range(len(tel)) if cls[i] == "clean" and det(tel[i]))
        n_att = sum(1 for i in range(len(tel)) if cls[i] == "attack_pre")
        tp = sum(1 for i in range(len(tel)) if cls[i] == "attack_pre" and det(tel[i]))
        per_sample.append({"detektor": name, "sampel_normal_bersih": n_norm, "fp": fp,
                           "fpr_persen": round(100 * fp / n_norm, 3) if n_norm else None,
                           "sampel_serangan_pra_mitigasi": n_att, "tp": tp,
                           "recall_persen": round(100 * tp / n_att, 2) if n_att else None})

    # Ablasi tingkat sistem.
    rows, run_rows = [], []
    for name, det in DETECTORS.items():
        for gate in (False, True):
            if name.startswith("flow") and gate:
                continue                      # gerbang = detektor itu sendiri
            for K in KS:
                confirms = simulate(tel, det, K, gate)
                fa = [c for c in confirms if cls[c[0]] == "clean" and cls[c[1]] == "clean"]
                det_times, detected, missed, censored = [], 0, 0, 0
                blk = {T: [] for T in IPS_TS}
                blk_cens = {T: 0 for T in IPS_TS}
                per_run = {}
                for c in confirms:
                    k = run_of.get(c[0])
                    if k is None or k in per_run:
                        continue
                    run = runs[k]
                    if run["start"] <= ts[c[0]] <= run["end"]:
                        per_run[k] = c
                for k, run in enumerate(runs):
                    c = per_run.get(k)
                    status, dt_ = "terlewat", None
                    if c is not None:
                        # +1 s: jalur pelaku berulang memblokir pada sampel konfirmasi itu sendiri.
                        if ts[c[0]] <= run["mitigated_at"] + 1.0:
                            status, dt_ = "terdeteksi", ts[c[0]] - run["start"]
                            detected += 1
                            det_times.append(dt_)
                            for T in IPS_TS:
                                if len(c[2]) >= T and ts[c[2][T - 1]] <= run["mitigated_at"] + 1.0:
                                    blk[T].append(ts[c[2][T - 1]] - run["start"])
                                else:
                                    blk_cens[T] += 1
                        else:
                            status = "tidak terukur"
                            censored += 1
                    else:
                        # serangan berakhir tanpa konfirmasi, tetapi apakah data pasca-mitigasi?
                        if run["real_block"] is not None:
                            status = "tidak terukur"
                            censored += 1
                        else:
                            missed += 1
                    run_rows.append({"detektor": name, "gerbang": "hidup" if gate else "mati", "K": K,
                                     "run_id": run["run_id"], "mulai": fmt(run["start"]), "status": status,
                                     "deteksi_s": round(dt_, 2) if dt_ is not None else ""})

                def st(xs):
                    return (round(statistics.mean(xs), 2), round(statistics.stdev(xs), 2) if len(xs) > 1 else 0.0) \
                        if xs else ("", "")
                m, s = st(det_times)
                row = {"detektor": name, "gerbang": "hidup" if gate else "mati", "K": K,
                       "alarm_palsu": len(fa), "jam_normal": round(clean_h, 2),
                       "alarm_palsu_per_24j": round(24 * len(fa) / clean_h, 2) if clean_h else None,
                       "run": len(runs), "terdeteksi": detected, "terlewat": missed, "tidak_terukur": censored,
                       "deteksi_rata_s": m, "deteksi_sd_s": s}
                for T in IPS_TS:
                    bm, bs = st(blk[T])
                    row[f"blokir_T{T}_rata_s"] = bm
                    row[f"blokir_T{T}_n"] = len(blk[T])
                row["waktu_alarm_palsu"] = "; ".join(fmt(ts[c[0]]) for c in fa[:12]) + (" …" if len(fa) > 12 else "")
                rows.append(row)

    def write(name, data):
        with open(os.path.join(out, name), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0].keys()))
            w.writeheader()
            w.writerows(data)

    write("ablasi_sistem.csv", rows)
    write("ablasi_per_run.csv", run_rows)
    write("metrik_per_sampel.csv", per_sample)

    # Validasi terhadap event nyata.
    real_fa = [e["timestamp_unix"] for e in ev if e.get("event_name") == "DOS_CONFIRMED"
               and not any(run["start"] - PRE_RUN_S <= e["timestamp_unix"] <= run["end"] + POST_RUN_S for run in runs)]
    meta = {
        "sampel": len(tel), "dari": fmt(ts[0]), "sampai": fmt(ts[-1]),
        "jam_normal_bersih": round(clean_h, 2), "run_serangan": len(runs),
        "konfirmasi_palsu_nyata": [fmt(t) for t in real_fa],
        "gerbang_ditahan_nyata": [fmt(e["timestamp_unix"]) for e in ev if e.get("event_name") == "DOS_CONFIRM_HELD"],
        "runs": [{"run_id": r["run_id"], "mulai": fmt(r["start"]),
                  "konfirmasi_nyata_s": round(r["real_confirm"] - r["start"], 2) if r["real_confirm"] else None,
                  "blokir_nyata_s": round(r["real_block"] - r["start"], 2) if r["real_block"] else None}
                 for r in runs],
    }
    with open(os.path.join(out, "ringkasan.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1, ensure_ascii=False)
    print(json.dumps({k: v for k, v in meta.items() if k != "runs"}, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
