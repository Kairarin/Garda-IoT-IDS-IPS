#!/usr/bin/env python3
"""
GARDA-IoT · pemisah fase dataset (analisis offline, HANYA MEMBACA)
==================================================================
Masalah yang diselesaikan
-------------------------
dos_attack.py memberi label "dos" selama SELURUH durasi run (mis. 80 detik),
padahal setelah IPS memasang blokir, trafik serangan dibuang di Pi dan ESP32
kembali melihat kondisi normal. Kalau label mentah dipakai langsung, sampel
"dos" yang sebenarnya normal membuat recall tampak rendah dan sampel noise
terhitung sebagai deteksi benar.

Skrip ini TIDAK mengubah label mentah (itu kebenaran dari sisi penyerang).
Ia menambahkan kolom FASE per sampel berdasarkan status firewall yang
tercatat sistem sendiri:

  normal                 label normal, tidak ada blokir aktif      -> metrik ML (kelas normal)
  attack_pre_mitigation  label dos, blokir belum aktif             -> metrik ML (kelas serangan)
  attack_mitigated       label dos, blokir aktif (trafik dibuang)  -> metrik IPS saja
  post_attack_blocked    label normal, blokir masih aktif          -> metrik IPS saja
  unlabelled             tidak ada label                            -> tidak dipakai

Sumber status blokir: field telemetri `block_active` (dibaca sistem dari set
nftables). Bila field itu tidak ada (data lama), dipakai interval blokir dari
event AUTO_BLOCK -> BLOCK_EXPIRED / UNBLOCK_APPLIED / BLOCK_NO_LONGER_ACTIVE.

Keluaran (folder baru, tidak pernah menimpa)
--------------------------------------------
  phase_rows.csv           satu baris per sampel telemetri + fase + waktu relatif
  dataset_with_phase.csv   (opsional, --csv) CSV dataset asli + kolom fase
  runs_summary.json        ringkasan per run (waktu, jalur blokir, recall, FPR, catatan)
  runs_summary.md          ringkasan yang sama untuk dibaca

Contoh (di Raspberry Pi)
------------------------
  python3 garda_phase_split.py --date 2026-12-22 \\
      --csv ~/ids_server/dataset_realtime_log.csv --runs-dir ~/ids_server/runs
  python3 garda_phase_split.py --run 20261222-100151-9dc7ac --run 20261222-100454-96f361

Hanya library standar Python 3.9+. Semua file masukan dibuka read-only.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import json
import os
import re
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone

VERSION = "1.0"
PHASES = ("normal", "attack_pre_mitigation", "attack_mitigated",
          "post_attack_blocked", "unlabelled")
USE_FOR = {
    "normal": "ml_normal",
    "attack_pre_mitigation": "ml_attack",
    "attack_mitigated": "ips_only",
    "post_attack_blocked": "ips_only",
    "unlabelled": "none",
}
FEATURES = ("interval_ms", "rtt_ms", "jitter_ms", "packet_rate_pps")
BLOCK_END_EVENTS = ("BLOCK_EXPIRED", "UNBLOCK_APPLIED", "BLOCK_NO_LONGER_ACTIVE")
TS_RE = re.compile(r'"timestamp_unix"\s*:\s*"?([0-9]+(?:\.[0-9]+)?)')
DEFAULT_TELEMETRY = "/var/log/garda-iot/telemetry.jsonl"
DEFAULT_EVENTS = "/var/log/garda-iot/events.jsonl"
FORBIDDEN_OUT_PREFIXES = ("/var/log", "/etc", "/var/lib/garda-iot", "/opt/garda-iot",
                          "/var/ossec", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys")

PHASE_HELP_ID = {
    "normal": "label normal, tanpa blokir (dipakai untuk metrik ML kelas normal)",
    "attack_pre_mitigation": "label dos, blokir belum aktif (dipakai untuk metrik ML kelas serangan)",
    "attack_mitigated": "label dos, blokir aktif: trafik serangan dibuang di Pi (hanya metrik IPS)",
    "post_attack_blocked": "serangan sudah berhenti, blokir masih aktif (hanya metrik IPS)",
    "unlabelled": "tanpa label (tidak dipakai)",
}


# ─── util ────────────────────────────────────────────────
def parse_tz(text: str) -> timezone:
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text.strip())
    if not m:
        raise argparse.ArgumentTypeError(f"zona waktu tidak valid: {text!r} (contoh +07:00)")
    sign = 1 if m.group(1) == "+" else -1
    return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))


def parse_time(text: str, tz: timezone) -> float:
    """ISO tanggal/jam (tanpa offset = zona --tz) atau angka unix."""
    text = text.strip()
    try:
        return float(text)
    except ValueError:
        pass
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz)
    return dt.timestamp()


def fmt_t(t: float | None, tz: timezone, with_date: bool = False) -> str:
    if t is None:
        return "-"
    dt = datetime.fromtimestamp(t, tz)
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if with_date else dt.strftime("%H:%M:%S.%f")[:-3]


def rnd(x, n=2):
    return None if x is None else round(float(x), n)


def fnum(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f == f else None  # buang NaN


def both(row, value):
    return row.get("rf_prediction") == value and row.get("xgb_prediction") == value


def ratio(a, b):
    return None if not b else round(a / b, 4)


def iter_jsonl(path: str, lo: float, hi: float, must_contain: str | None = None):
    """Baca JSONL baris demi baris (read-only); hanya parse baris dalam [lo, hi]."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if must_contain and must_contain not in line:
                continue
            m = TS_RE.search(line)
            if not m:
                continue
            t = float(m.group(1))
            if t < lo or t > hi:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            obj["_t"] = t
            yield obj


def check_out_dir(out: str, inputs: list[str]) -> str:
    out = os.path.abspath(os.path.expanduser(out))
    real = os.path.realpath(out)
    for p in FORBIDDEN_OUT_PREFIXES:
        if real == p or real.startswith(p + os.sep):
            raise SystemExit(f"[TOLAK] folder keluaran {real} berada di area sistem ({p}).")
    for inp in inputs:
        if inp and os.path.dirname(os.path.realpath(inp)) == real:
            raise SystemExit(f"[TOLAK] folder keluaran sama dengan folder data masukan ({real}).")
    if os.path.exists(real):
        if not os.path.isdir(real) or os.listdir(real):
            raise SystemExit(f"[TOLAK] folder keluaran {real} sudah ada dan tidak kosong; pilih folder baru.")
    else:
        os.makedirs(real)
    return real


def write_new(path: str):
    """Buka file baru untuk ditulis; gagal bila sudah ada (tidak pernah menimpa)."""
    return open(path, "x", newline="", encoding="utf-8")


# ─── run & blokir ────────────────────────────────────────
def find_runs(events_path: str):
    runs, open_run = [], None
    for e in iter_jsonl(events_path, 0, float("inf"), must_contain='"LABEL_CHANGED"'):
        if e.get("event_name") != "LABEL_CHANGED":
            continue
        label = e.get("label")
        if label == "dos":
            if open_run:
                open_run["end"] = e["_t"]
                open_run["end_reason"] = "run_berikutnya_dimulai"
                runs.append(open_run)
            open_run = {"run_id": e.get("run_id") or f"tanpa-id-{int(e['_t'])}",
                        "scenario": e.get("scenario"), "start": e["_t"],
                        "end": None, "end_reason": None}
        elif open_run:
            open_run["end"] = e["_t"]
            open_run["end_reason"] = "label_normal"
            runs.append(open_run)
            open_run = None
    if open_run:
        open_run["end_reason"] = "belum_berakhir"
        runs.append(open_run)
    return runs


def block_intervals(events):
    """Interval blokir dari event (dipakai bila telemetri tidak punya block_active)."""
    ivs = []
    evs = sorted(events, key=lambda e: e["_t"])
    for i, e in enumerate(evs):
        if e.get("event_name") != "AUTO_BLOCK" or e.get("result") not in (None, "SUCCESS"):
            continue
        t0, case = e["_t"], e.get("case_id")
        exp = t0 + (fnum(e.get("block_duration_seconds")) or 60.0)
        end, end_ev = None, None
        for f in evs[i + 1:]:
            if case and f.get("case_id") not in (case, None):
                continue
            name = f.get("event_name")
            if name == "BLOCK_EXTENDED":
                exp = max(exp, f["_t"] + (fnum(f.get("new_timeout_seconds")) or 60.0))
            elif name in BLOCK_END_EVENTS:
                end, end_ev = f["_t"], f
                break
            elif name == "AUTO_BLOCK" and f["_t"] > exp:
                break
        ivs.append({"start": t0, "end": end if end is not None else exp, "case_id": case,
                    "start_event": e, "end_event": end_ev, "end_estimated": end is None})
    merged = []
    for iv in sorted(ivs, key=lambda x: x["start"]):
        if merged and iv["start"] <= merged[-1]["end"]:
            if iv["end"] > merged[-1]["end"]:
                merged[-1]["end"] = iv["end"]
                merged[-1]["end_event"] = iv["end_event"]
                merged[-1]["end_estimated"] = iv["end_estimated"]
            continue
        merged.append(dict(iv))
    return merged


def in_intervals(t, ivs, starts):
    i = bisect.bisect_right(starts, t) - 1
    return i >= 0 and ivs[i]["start"] <= t < ivs[i]["end"]


# ─── klasifikasi fase ────────────────────────────────────
def phase_of(label, blocked):
    if label == "dos":
        return "attack_mitigated" if blocked else "attack_pre_mitigation"
    if label == "normal":
        return "post_attack_blocked" if blocked else "normal"
    return "unlabelled"


def summarize_rows(rows):
    out = {"n": len(rows),
           "both_dos": sum(1 for r in rows if both(r, "dos")),
           "both_normal": sum(1 for r in rows if both(r, "normal")),
           "rf_dos": sum(1 for r in rows if r.get("rf_prediction") == "dos"),
           "xgb_dos": sum(1 for r in rows if r.get("xgb_prediction") == "dos")}
    out["split"] = out["n"] - out["both_dos"] - out["both_normal"]
    med = {}
    for f in FEATURES:
        vals = [v for v in (fnum(r.get(f)) for r in rows) if v is not None]
        med[f] = rnd(statistics.median(vals), 2) if vals else None
    out["median"] = med
    states = {}
    for r in rows:
        s = r.get("final_state")
        states[s] = states.get(s, 0) + 1
    out["final_state"] = dict(sorted(states.items(), key=lambda kv: -kv[1]))
    return out


def analyze(args):
    tz = args.tz
    for p in (args.telemetry, args.events):
        if not os.path.isfile(p):
            raise SystemExit(f"[GAGAL] file tidak ditemukan: {p}")
    if args.csv and not os.path.isfile(args.csv):
        raise SystemExit(f"[GAGAL] file CSV tidak ditemukan: {args.csv}")

    # 1) Run dari event LABEL_CHANGED.
    runs = find_runs(args.events)
    since = parse_time(args.since, tz) if args.since else None
    until = parse_time(args.until, tz) if args.until else None
    if args.date:
        d0 = parse_time(args.date, tz)
        since, until = d0, d0 + 86400
    if args.run:
        wanted = set(args.run)
        runs = [r for r in runs if r["run_id"] in wanted]
        missing = wanted - {r["run_id"] for r in runs}
        if missing:
            raise SystemExit(f"[GAGAL] run tidak ditemukan di events: {', '.join(sorted(missing))}")
    if since is not None:
        runs = [r for r in runs if r["start"] >= since]
    if until is not None:
        runs = [r for r in runs if r["start"] < until]
    if not runs and since is None:
        raise SystemExit("[GAGAL] tidak ada run (event LABEL_CHANGED) yang cocok.")

    baseline_s = args.baseline_minutes * 60.0
    lo = min([r["start"] for r in runs] + ([since] if since is not None else [])) - baseline_s - 5
    hi_runs = max([r["end"] or r["start"] for r in runs] + ([until] if until is not None else [lo]))
    for r in runs:
        if r["end"] is None:
            r["end"] = hi_runs

    # 2) Event di jendela analisis (+ ekor 1 jam untuk akhir blokir panjang).
    events = list(iter_jsonl(args.events, lo - 3700, hi_runs + 3700))
    ivs = block_intervals(events)
    iv_starts = [iv["start"] for iv in ivs]
    hi = max([hi_runs] + [iv["end"] for iv in ivs if lo <= iv["start"] <= hi_runs]) + 5
    if until is not None and not runs:
        hi = until

    # 3) Telemetri + fase per sampel.
    tel = sorted(iter_jsonl(args.telemetry, lo, hi), key=lambda r: r["_t"])
    if not tel:
        raise SystemExit("[GAGAL] tidak ada telemetri di jendela analisis.")
    run_starts = [r["start"] for r in runs]
    src_count = {"telemetry": 0, "events": 0}
    disagree = 0
    for row in tel:
        t = row["_t"]
        ev_blocked = in_intervals(t, ivs, iv_starts)
        if isinstance(row.get("block_active"), bool):
            blocked = row["block_active"]
            src_count["telemetry"] += 1
            # Abaikan ±2,5 dtk di tepi interval (event dicatat watchdog tiap 2 dtk).
            if blocked != ev_blocked and not any(abs(t - iv[k]) <= 2.5 for iv in ivs for k in ("start", "end")):
                disagree += 1
        else:
            blocked = ev_blocked
            src_count["events"] += 1
        label = row.get("label")
        ph = phase_of(label, blocked)
        run = None
        i = bisect.bisect_right(run_starts, t) - 1
        if i >= 0:
            cand = runs[i]
            if t <= cand["end"] or ph == "post_attack_blocked":
                run = cand
        row["_phase"], row["_blocked"], row["_run"] = ph, blocked, run
        row["_trel"] = (t - run["start"]) if run else None

    # 4) Ringkasan per run.
    by_name = {}
    for e in events:
        by_name.setdefault(e.get("event_name"), []).append(e)
    for v in by_name.values():
        v.sort(key=lambda e: e["_t"])

    def first_ev(name, t0, t1, case=None):
        for e in by_name.get(name, []):
            if t0 <= e["_t"] <= t1 and (case is None or e.get("case_id") == case):
                return e
        return None

    summaries = []
    for k, run in enumerate(runs):
        s, e_ = run["start"], run["end"]
        nxt = runs[k + 1]["start"] if k + 1 < len(runs) else hi
        rows_run = [r for r in tel if s <= r["_t"] <= e_]
        notes = []
        meta = {}
        if args.runs_dir:
            p = os.path.join(os.path.expanduser(args.runs_dir), f"{run['run_id']}.json")
            if os.path.isfile(p):
                try:
                    with open(p, encoding="utf-8") as f:
                        meta = json.load(f)
                except (OSError, ValueError):
                    meta = {}
        before = [r for r in tel if r["_t"] < s]
        last_before = before[-1] if before else None
        conf = first_ev("DOS_CONFIRMED", s, e_)
        case = conf.get("case_id") if conf else None
        t_conf = conf["_t"] if conf else None
        counter_at_start = int(fnum(last_before.get("attack_counter")) or 0) if last_before else 0
        upto = t_conf if t_conf else e_
        reset_seen = any(int(fnum(r.get("attack_counter")) or 0) == 0 for r in rows_run if r["_t"] <= upto)
        head_start = counter_at_start > 0 and not reset_seen
        started_blocked = bool(rows_run and rows_run[0]["_blocked"])
        first_ml = next((r for r in rows_run if both(r, "dos")), None)

        # Blokir yang dipicu run ini (atau yang sudah aktif saat run dimulai).
        iv = next((x for x in ivs if s <= x["start"] <= e_), None)
        if iv is None and started_blocked:
            iv = next((x for x in ivs if x["start"] <= s < x["end"]), None)
        ab = iv["start_event"] if iv else None
        ips_thr = int(fnum(rows_run[0].get("ips_threshold")) or 20) if rows_run else 20
        auto_block = None
        if ab and s <= ab["_t"] <= e_:
            ipc = fnum(ab.get("ips_counter"))
            path = "repeat_memory" if ipc is not None and ipc < ips_thr else "threshold"
            auto_block = {
                "time": fmt_t(ab["_t"], tz), "t_rel_s": rnd(ab["_t"] - s),
                "since_confirmed_s": rnd(ab["_t"] - t_conf) if t_conf else None,
                "block_duration_seconds": fnum(ab.get("block_duration_seconds")),
                "offender_strike": fnum(ab.get("offender_strike")),
                "escalated": ab.get("escalated"), "ips_counter": ipc, "ips_threshold": ips_thr,
                "path": path, "case_id": ab.get("case_id"),
            }
            if path == "repeat_memory":
                notes.append(
                    f"Auto Block lewat memori pelaku berulang (ips_counter={int(ipc)} < {ips_thr}): IP masih "
                    "diingat dari blokir sebelumnya, jadi blokir dipasang pada sampel serangan pertama. "
                    "Waktu blokir run ini tidak sebanding dengan run jalur ambang.")
        block_case = iv["case_id"] if iv else None
        ends = None
        if iv:
            ee = iv["end_event"]
            ends = {"time": fmt_t(iv["end"], tz), "t_rel_s": rnd(iv["end"] - s),
                    "after_attack_end_s": rnd(iv["end"] - e_),
                    "event": ee.get("event_name") if ee else None,
                    "reason": ee.get("reason") if ee else None,
                    "observed_block_duration_seconds": fnum(ee.get("observed_block_duration_seconds")) if ee else rnd(iv["end"] - iv["start"]),
                    "estimated": iv["end_estimated"]}
        exts = []
        if iv:
            for x in by_name.get("BLOCK_EXTENDED", []):
                # Hanya sampai run berikutnya mulai: perpanjangan setelah itu milik run berikutnya.
                if (iv["start"] <= x["_t"] <= iv["end"] and s <= x["_t"] < nxt
                        and (block_case is None or x.get("case_id") == block_case)):
                    exts.append({"time": fmt_t(x["_t"], tz), "t_rel_s": rnd(x["_t"] - s),
                                 "after_attack_end_s": rnd(x["_t"] - e_),
                                 "dropped_pps": fnum(x.get("dropped_pps")),
                                 "block_age_seconds": fnum(x.get("block_age_seconds")),
                                 "new_timeout_seconds": fnum(x.get("new_timeout_seconds"))})
        post_ext = [x for x in exts if x["after_attack_end_s"] is not None and x["after_attack_end_s"] > 2.0]
        if post_ext:
            last = post_ext[-1]
            notes.append(
                f"Blokir diperpanjang {len(post_ext)}x setelah serangan berhenti (terakhir +{last['after_attack_end_s']} dtk "
                f"setelah serangan berhenti, {last['dropped_pps']} pps, umur blokir {last['block_age_seconds']} dtk). "
                "Pola ini cocok dengan retransmisi TCP dari koneksi yang terbuka saat blokir dipasang; "
                "durasi blokir teramati ikut memanjang.")
        # Event BLOCK_EXTENDED dibatasi 1 per 30 dtk, jadi lonjakan paket dibuang setelah
        # serangan berhenti juga dicari langsung dari telemetri (dropped_pps per sampel).
        bursts = []
        if iv:
            for r in tel:
                if r["_t"] <= e_ + 2.0 or r["_t"] > iv["end"] or r["_t"] >= nxt:
                    continue
                d = fnum(r.get("dropped_pps"))
                if d is None or d < args.flow_min_pps:
                    continue
                if bursts and r["_t"] - bursts[-1]["_last"] <= 3.0:
                    bursts[-1]["_last"] = r["_t"]
                    bursts[-1]["dropped_pps"] = max(bursts[-1]["dropped_pps"], d)
                    continue
                bursts.append({"time": fmt_t(r["_t"], tz), "after_attack_end_s": rnd(r["_t"] - e_),
                               "block_age_s": rnd(r["_t"] - iv["start"]), "dropped_pps": d, "_last": r["_t"]})
            for b in bursts:
                b.pop("_last", None)
        if bursts and not post_ext:
            notes.append(
                f"Ada {len(bursts)} lonjakan paket dibuang >= {args.flow_min_pps:g} pps setelah serangan berhenti "
                f"(umur blokir: {', '.join(str(b['block_age_s']) for b in bursts)} dtk); kemungkinan retransmisi TCP.")
        if iv and k + 1 < len(runs) and iv["end"] > nxt:
            notes.append(
                f"Run berikutnya ({runs[k + 1]['run_id']}) dimulai {rnd(nxt - e_)} dtk setelah serangan ini berhenti, "
                "saat blokir masih aktif; perpanjangan dan paket dibuang setelah itu dihitung untuk run berikutnya.")
        tele = first_ev("TELEGRAM_ALERT_SENT", s, nxt, case) if case else None
        rec = first_ev("RECOVERY_COMPLETE", t_conf or s, nxt, case) if case else None
        held = [x for x in by_name.get("DOS_CONFIRM_HELD", []) if s <= x["_t"] <= e_]

        dos_rows = [r for r in tel if r["_run"] is run and r.get("label") == "dos"]
        pre = [r for r in dos_rows if r["_phase"] == "attack_pre_mitigation"]
        mit = [r for r in dos_rows if r["_phase"] == "attack_mitigated"]
        post = [r for r in tel if r["_run"] is run and r["_phase"] == "post_attack_blocked"]
        base = [r for r in tel if s - baseline_s <= r["_t"] < s and r["_phase"] == "normal"
                and not any(x["start"] <= r["_t"] <= x["end"] for x in runs)]
        share_mit = ratio(len(mit), len(dos_rows))
        if share_mit is not None and share_mit >= 0.5:
            notes.append(
                f"{share_mit * 100:.0f}% baris berlabel dos direkam saat blokir aktif (ESP32 tidak menerima serangan). "
                "Baris ini jangan dipakai sebagai sampel serangan untuk metrik ML.")
        if head_start:
            notes.append(
                f"Counter K sudah {counter_at_start} saat serangan mulai dan tidak kembali 0 sebelum konfirmasi: "
                "waktu deteksi bisa tampak lebih cepat.")
        if started_blocked:
            notes.append("Serangan dimulai saat IP masih diblokir: sampel termitigasi sejak awal.")
        if not conf:
            notes.append("Tidak ada DOS_CONFIRMED selama run.")
        if held:
            notes.append(f"{len(held)} konfirmasi ditahan gerbang bukti trafik (DOS_CONFIRM_HELD) selama run.")
        missed = [{"t_rel_s": rnd(r["_t"] - s), "packet_rate_pps": fnum(r.get("packet_rate_pps")),
                   "rf": r.get("rf_prediction"), "xgb": r.get("xgb_prediction")}
                  for r in pre if not both(r, "dos")][:10]
        summaries.append({
            "run_id": run["run_id"], "scenario": run.get("scenario") or meta.get("scenario"),
            "start": fmt_t(s, tz, True), "end": fmt_t(e_, tz, True), "end_reason": run["end_reason"],
            "duration_s": rnd(e_ - s),
            "attacker": {k2: meta.get(k2) for k2 in ("threads", "delay_ms", "requests_ok", "requests_failed",
                                                     "rps_effective", "latency_ms_avg") if k2 in meta} or None,
            "state_before": {"final_state": last_before.get("final_state") if last_before else None,
                             "attack_counter": counter_at_start,
                             "seconds_before_start": rnd(s - last_before["_t"]) if last_before else None},
            "head_start": head_start,
            "started_while_blocked": started_blocked,
            "first_ml_dos_t_rel_s": rnd(first_ml["_t"] - s) if first_ml else None,
            "confirmed": {"time": fmt_t(t_conf, tz), "t_rel_s": rnd(t_conf - s), "case_id": case,
                          "xai_reason": conf.get("xai_reason"), "xai_top_feature": conf.get("xai_top_feature"),
                          "mitre": conf.get("mitre"),
                          } if conf else None,
            "telegram_alert": {"t_rel_s": rnd(tele["_t"] - s),
                               "delivery_latency_seconds": fnum(tele.get("delivery_latency_seconds"))} if tele else None,
            "auto_block": auto_block,
            "recovery_complete_t_rel_s": rnd(rec["_t"] - s) if rec else None,
            "block_end": ends,
            "block_extended_events": exts,
            "post_attack_extensions": len(post_ext),
            "post_attack_drop_bursts": bursts,
            "held_events": len(held),
            "rows": {"attack_pre_mitigation": summarize_rows(pre), "attack_mitigated": summarize_rows(mit),
                     "post_attack_blocked": summarize_rows(post), "baseline_normal": summarize_rows(base)},
            "metrics": {
                "dos_rows": len(dos_rows),
                "share_dos_rows_mitigated": share_mit,
                "recall_pre_both": ratio(sum(1 for r in pre if both(r, "dos")), len(pre)),
                "recall_pre_rf": ratio(sum(1 for r in pre if r.get("rf_prediction") == "dos"), len(pre)),
                "recall_pre_xgb": ratio(sum(1 for r in pre if r.get("xgb_prediction") == "dos"), len(pre)),
                "naive_recall_all_dos_rows_both": ratio(sum(1 for r in dos_rows if both(r, "dos")), len(dos_rows)),
                "baseline_minutes": args.baseline_minutes,
                "baseline_fpr_both": ratio(sum(1 for r in base if both(r, "dos")), len(base)),
                "baseline_fpr_rf": ratio(sum(1 for r in base if r.get("rf_prediction") == "dos"), len(base)),
                "baseline_fpr_xgb": ratio(sum(1 for r in base if r.get("xgb_prediction") == "dos"), len(base)),
                "baseline_non_normal_state": ratio(sum(1 for r in base if r.get("final_state") != "NORMAL"), len(base)),
                "missed_pre_rows": missed,
            },
            "notes": notes,
        })

    # 5) Ringkasan gabungan.
    def pooled(key_rows, pred):
        rows = [r for s_ in key_rows for r in s_]
        return ratio(sum(1 for r in rows if pred(r)), len(rows)), len(rows)
    pre_all = [r for r in tel if r["_phase"] == "attack_pre_mitigation" and r["_run"] is not None]
    dos_all = [r for r in tel if r.get("label") == "dos" and r["_run"] is not None]
    base_ids, base_all = set(), []
    for run in runs:
        for r in tel:
            if run["start"] - baseline_s <= r["_t"] < run["start"] and r["_phase"] == "normal" \
                    and not any(x["start"] <= r["_t"] <= x["end"] for x in runs) and id(r) not in base_ids:
                base_ids.add(id(r))
                base_all.append(r)
    pooled_out = {
        "runs": len(runs),
        "pre_rows": len(pre_all), "pre_detected_both": sum(1 for r in pre_all if both(r, "dos")),
        "recall_pre_both": ratio(sum(1 for r in pre_all if both(r, "dos")), len(pre_all)),
        "dos_rows": len(dos_all), "naive_recall_both": ratio(sum(1 for r in dos_all if both(r, "dos")), len(dos_all)),
        "share_dos_rows_mitigated": ratio(sum(1 for r in dos_all if r["_phase"] == "attack_mitigated"), len(dos_all)),
        "baseline_rows": len(base_all), "baseline_fpr_both": ratio(sum(1 for r in base_all if both(r, "dos")), len(base_all)),
    }
    window = {"from": fmt_t(lo, tz, True), "to": fmt_t(hi, tz, True), "telemetry_rows": len(tel),
              "block_source": src_count, "block_source_disagreements": disagree,
              "phase_counts": {p: sum(1 for r in tel if r["_phase"] == p) for p in PHASES}}
    return tel, runs, ivs, iv_starts, summaries, pooled_out, window, (lo, hi)


# ─── keluaran ────────────────────────────────────────────
ROW_COLS = ["timestamp", "timestamp_unix", "run_id", "label", "phase", "use_for", "t_rel_s",
            "block_active", "block_source", "interval_ms", "rtt_ms", "jitter_ms", "packet_rate_pps",
            "rf_prediction", "xgb_prediction", "temporary_status", "final_state", "attack_counter",
            "ips_counter", "flow_pps", "dropped_pps", "delivered_pps", "case_id"]


def write_rows(path, tel):
    with write_new(path) as f:
        w = csv.writer(f)
        w.writerow(ROW_COLS)
        for r in tel:
            flow, drop = fnum(r.get("flow_pps")), fnum(r.get("dropped_pps"))
            w.writerow([
                r.get("timestamp"), f"{r['_t']:.3f}", r["_run"]["run_id"] if r["_run"] and r["_trel"] is not None else "",
                r.get("label", ""), r["_phase"], USE_FOR[r["_phase"]],
                "" if r["_trel"] is None else f"{r['_trel']:.3f}",
                int(bool(r["_blocked"])), "telemetry" if isinstance(r.get("block_active"), bool) else "events",
                *[r.get(k2, "") for k2 in ("interval_ms", "rtt_ms", "jitter_ms", "packet_rate_pps",
                                           "rf_prediction", "xgb_prediction", "temporary_status",
                                           "final_state", "attack_counter", "ips_counter")],
                "" if flow is None else flow, "" if drop is None else drop,
                "" if flow is None or drop is None else round(max(0.0, flow - drop), 2),
                r.get("case_id") or "",
            ])


def write_dataset(path, csv_in, tel, runs, ivs, iv_starts, lo, hi):
    """CSV dataset asli + kolom fase (dicocokkan lewat timestamp_unix)."""
    index = {round(r["_t"], 3): r for r in tel}
    keys = sorted(index)
    run_starts = [r["start"] for r in runs]
    stats = {"rows": 0, "matched": 0, "from_events": 0}
    with open(csv_in, newline="", encoding="utf-8") as fi, write_new(path) as fo:
        rd = csv.DictReader(fi)
        cols = list(rd.fieldnames or []) + ["phase", "use_for", "run_id", "t_rel_s", "block_active", "phase_source"]
        w = csv.DictWriter(fo, fieldnames=cols, extrasaction="ignore", restval="")
        w.writeheader()
        for row in rd:
            t = fnum(row.get("timestamp_unix"))
            if t is None or t < lo or t > hi:
                continue
            stats["rows"] += 1
            r = index.get(round(t, 3))
            if r is None:
                j = bisect.bisect_left(keys, t)
                for c in (j - 1, j):
                    if 0 <= c < len(keys) and abs(keys[c] - t) <= 0.05:
                        r = index[keys[c]]
            if r is not None:
                stats["matched"] += 1
                ph, blocked, run, trel, src = r["_phase"], r["_blocked"], r["_run"], r["_trel"], "telemetry"
                if ph == "unlabelled":  # telemetri lama tanpa label: pakai label_aktual CSV
                    ph = phase_of(row.get("label_aktual"), blocked)
            else:
                stats["from_events"] += 1
                blocked = in_intervals(t, ivs, iv_starts)
                ph = phase_of(row.get("label_aktual"), blocked)
                i = bisect.bisect_right(run_starts, t) - 1
                run = runs[i] if i >= 0 and (t <= runs[i]["end"] or ph == "post_attack_blocked") else None
                trel = (t - run["start"]) if run else None
                src = "events"
            row.update({"phase": ph, "use_for": USE_FOR[ph],
                        "run_id": run["run_id"] if run and trel is not None else "",
                        "t_rel_s": "" if trel is None else f"{trel:.3f}",
                        "block_active": int(bool(blocked)), "phase_source": src})
            w.writerow(row)
    return stats


def pct(x):
    return "-" if x is None else f"{x * 100:.1f}%"


def write_md(path, summaries, pooled, window, args, dataset_stats):
    L = []
    L.append("# Ringkasan fase serangan GARDA-IoT")
    L.append("")
    L.append(f"Dibuat {datetime.now(args.tz).strftime('%Y-%m-%d %H:%M:%S')} oleh garda_phase_split.py v{VERSION} "
             "(hanya membaca data mentah).")
    L.append(f"Jendela data: {window['from']} s/d {window['to']}, {window['telemetry_rows']} sampel telemetri. "
             f"Status blokir dari telemetri: {window['block_source']['telemetry']} sampel, dari event: "
             f"{window['block_source']['events']} sampel, beda sumber: {window['block_source_disagreements']}.")
    L.append("")
    L.append("## Definisi fase")
    L.append("")
    L.append("| Fase | Arti | Dipakai untuk |")
    L.append("|---|---|---|")
    for p in PHASES:
        L.append(f"| `{p}` | {PHASE_HELP_ID[p]} | `{USE_FOR[p]}` |")
    L.append("")
    L.append("## Gabungan semua run")
    L.append("")
    L.append(f"- Run: {pooled['runs']}")
    L.append(f"- Recall per sampel (RF dan XGB sama-sama dos) pada fase `attack_pre_mitigation`: "
             f"**{pct(pooled['recall_pre_both'])}** ({pooled['pre_detected_both']}/{pooled['pre_rows']})")
    L.append(f"- Pembanding bila label mentah dipakai (semua baris dos): {pct(pooled['naive_recall_both'])} "
             f"dari {pooled['dos_rows']} baris; {pct(pooled['share_dos_rows_mitigated'])} baris dos direkam saat blokir aktif")
    L.append(f"- FPR per sampel di kondisi normal sebelum serangan ({args.baseline_minutes:g} menit per run): "
             f"{pct(pooled['baseline_fpr_both'])} dari {pooled['baseline_rows']} sampel")
    L.append("")
    L.append("## Waktu per run (detik sejak serangan mulai)")
    L.append("")
    L.append("| Run | Mulai | State sebelum | ML dos pertama | Terkonfirmasi | Telegram | Auto Block | Jalur blokir | IDS NORMAL | Serangan berhenti | Blokir berakhir |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for s in summaries:
        ab = s["auto_block"] or {}
        be = s["block_end"] or {}
        L.append("| {rid} | {st} | {sb} | {ml} | {cf} | {tg} | {abt} | {path} | {rec} | {dur} | {be} |".format(
            rid=s["run_id"], st=s["start"][11:19],
            sb=(f"{s['state_before']['final_state']} (K={s['state_before']['attack_counter']}"
                + ("; CURI START" if s["head_start"] else
                   ("; K kembali 0 sebelum deteksi" if s["state_before"]["attack_counter"] else "")) + ")"),
            ml=s["first_ml_dos_t_rel_s"] if s["first_ml_dos_t_rel_s"] is not None else "-",
            cf=(s["confirmed"] or {}).get("t_rel_s", "-"),
            tg=(s["telegram_alert"] or {}).get("t_rel_s", "-"),
            abt=(f"{ab.get('t_rel_s')} ({int(ab['block_duration_seconds'])} dtk, ke-{int(ab['offender_strike'])})"
                 if ab.get("block_duration_seconds") and ab.get("offender_strike") else ab.get("t_rel_s", "-")),
            path=ab.get("path", "-"),
            rec=s["recovery_complete_t_rel_s"] if s["recovery_complete_t_rel_s"] is not None else "-",
            dur=s["duration_s"],
            be=(f"{be.get('time', '-')[:8]} ({be.get('observed_block_duration_seconds')} dtk)" if be else "-")))
    L.append("")
    L.append("## Sampel per run")
    L.append("")
    L.append("| Run | Baris dos | Sebelum blokir | Saat blokir | Recall sebelum blokir | Recall label mentah | FPR normal | Median pps sebelum / saat blokir |")
    L.append("|---|---|---|---|---|---|---|---|")
    for s in summaries:
        m, rw = s["metrics"], s["rows"]
        L.append("| {rid} | {n} | {pre} | {mit} ({sh}) | {rp} | {rn} | {fpr} (n={bn}) | {mp} / {mm} |".format(
            rid=s["run_id"], n=m["dos_rows"], pre=rw["attack_pre_mitigation"]["n"],
            mit=rw["attack_mitigated"]["n"], sh=pct(m["share_dos_rows_mitigated"]),
            rp=pct(m["recall_pre_both"]), rn=pct(m["naive_recall_all_dos_rows_both"]),
            fpr=pct(m["baseline_fpr_both"]), bn=rw["baseline_normal"]["n"],
            mp=rw["attack_pre_mitigation"]["median"]["packet_rate_pps"],
            mm=rw["attack_mitigated"]["median"]["packet_rate_pps"]))
    L.append("")
    L.append("## Catatan per run")
    L.append("")
    for s in summaries:
        L.append(f"**{s['run_id']}** ({s['scenario'] or '-'})")
        if s["confirmed"] and s["confirmed"].get("xai_reason"):
            L.append(f"- Alasan XAI saat konfirmasi: {s['confirmed']['xai_reason']}")
        if s["block_extended_events"]:
            ex = ", ".join(f"+{x['t_rel_s']} dtk ({x['dropped_pps']} pps, umur {x['block_age_seconds']} dtk)"
                           for x in s["block_extended_events"])
            L.append(f"- Event perpanjangan blokir: {ex}")
        if s["post_attack_drop_bursts"]:
            bs = ", ".join(f"+{b['after_attack_end_s']} dtk setelah berhenti ({b['dropped_pps']} pps, umur blokir {b['block_age_s']} dtk)"
                           for b in s["post_attack_drop_bursts"])
            L.append(f"- Lonjakan paket dibuang setelah serangan berhenti: {bs}")
        if s["metrics"]["missed_pre_rows"]:
            ms = ", ".join(f"+{x['t_rel_s']} dtk ({x['packet_rate_pps']} pps, {x['rf']}/{x['xgb']})"
                           for x in s["metrics"]["missed_pre_rows"])
            L.append(f"- Sampel sebelum blokir yang tidak terdeteksi kedua model: {ms}")
        for n in s["notes"]:
            L.append(f"- {n}")
        L.append("")
    if dataset_stats:
        L.append("## Dataset CSV")
        L.append("")
        L.append(f"`dataset_with_phase.csv`: {dataset_stats['rows']} baris di jendela, {dataset_stats['matched']} "
                 f"dicocokkan dengan telemetri lewat timestamp_unix, {dataset_stats['from_events']} memakai interval event.")
        L.append("")
    L.append("Untuk metrik ML pakai baris `use_for` = `ml_attack` / `ml_normal`; baris `ips_only` untuk analisis IPS.")
    with write_new(path) as f:
        f.write("\n".join(L) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Pisahkan fase serangan (sebelum/saat blokir) pada data GARDA-IoT. Hanya membaca.")
    ap.add_argument("--telemetry", default=DEFAULT_TELEMETRY)
    ap.add_argument("--events", default=DEFAULT_EVENTS)
    ap.add_argument("--csv", help="CSV dataset (mis. ~/ids_server/dataset_realtime_log.csv) untuk diberi kolom fase")
    ap.add_argument("--runs-dir", help="folder runs/*.json dari dos_attack.py (metadata, opsional)")
    ap.add_argument("--run", action="append", help="run_id (boleh berulang)")
    ap.add_argument("--date", help="tanggal YYYY-MM-DD (zona --tz)")
    ap.add_argument("--since", help="awal (ISO atau unix)")
    ap.add_argument("--until", help="akhir (ISO atau unix)")
    ap.add_argument("--baseline-minutes", type=float, default=10.0, help="menit kondisi normal sebelum tiap run untuk FPR (bawaan 10)")
    ap.add_argument("--flow-min-pps", type=float, default=5.0, help="ambang paket dibuang/detik untuk lonjakan (bawaan 5, sama dengan GARDA_FLOW_MIN_PPS)")
    ap.add_argument("--tz", type=parse_tz, default=parse_tz("+07:00"), help="zona waktu tampilan (bawaan +07:00)")
    ap.add_argument("--out", default=None, help="folder keluaran BARU (bawaan ./garda_phase_<waktu>)")
    args = ap.parse_args(argv)
    for opt in ("telemetry", "events", "csv", "runs_dir"):
        v = getattr(args, opt)
        if v:
            setattr(args, opt, os.path.expanduser(v))
    out = args.out or f"garda_phase_{datetime.now(args.tz).strftime('%Y%m%d-%H%M%S')}"
    t0 = time.monotonic()
    tel, runs, ivs, iv_starts, summaries, pooled_out, window, (lo, hi) = analyze(args)
    out = check_out_dir(out, [args.telemetry, args.events, args.csv])
    write_rows(os.path.join(out, "phase_rows.csv"), tel)
    dstats = None
    if args.csv:
        dstats = write_dataset(os.path.join(out, "dataset_with_phase.csv"), args.csv, tel, runs, ivs, iv_starts, lo, hi)
    result = {"tool": "garda_phase_split.py", "version": VERSION,
              "generated_at": datetime.now(args.tz).isoformat(timespec="seconds"),
              "inputs": {"telemetry": args.telemetry, "events": args.events, "csv": args.csv, "runs_dir": args.runs_dir},
              "window": window, "pooled": pooled_out, "runs": summaries, "dataset": dstats,
              "phase_definitions": PHASE_HELP_ID}
    with write_new(os.path.join(out, "runs_summary.json")) as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    write_md(os.path.join(out, "runs_summary.md"), summaries, pooled_out, window, args, dstats)
    print(f"[OK] {len(summaries)} run, {len(tel)} sampel, {time.monotonic() - t0:.1f} dtk -> {out}")
    for s in summaries:
        m = s["metrics"]
        print(f"  {s['run_id']}: dos={m['dos_rows']} saat_blokir={pct(m['share_dos_rows_mitigated'])} "
              f"recall_sebelum_blokir={pct(m['recall_pre_both'])} recall_label_mentah={pct(m['naive_recall_all_dos_rows_both'])} "
              f"jalur_blokir={(s['auto_block'] or {}).get('path', '-')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
