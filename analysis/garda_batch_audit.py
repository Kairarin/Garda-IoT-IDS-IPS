#!/usr/bin/env python3
"""
garda_batch_audit.py · audit satu batch garda-repeat-runs (hanya membaca)
=========================================================================
Menggabungkan summary.csv batch, log dos_attack.py per run, runs/<id>.json,
events.jsonl, telemetry.jsonl, phase_rows.csv (keluaran garda_phase_split.py)
dan (opsional) alert Wazuh, lalu menulis ke folder keluaran baru:

  per_run.csv        satu baris per run (batch + pilot): waktu, request lolos,
                     blokir, pemulihan, kelengkapan data, Telegram, Wazuh
  ml_metrics.csv     recall per sampel sebelum blokir + FPR normal antar-run
                     per model, gabungan, dan pembanding packet_rate > 5
  stats.csv          rata-rata, SD, median, min-maks, CI 95 % (t) per metrik
                     untuk batch_sah, batch_semua dan pilot
  summary.json       semua angka di atas + alarm palsu tingkat sistem
  timeline_runs.txt  jejak sampel per run dari 5 s sebelum mulai sampai blokir
  audit_batch.xlsx   (dengan --xlsx) tabel yang sama dalam satu file Excel

Library standar saja (jalan di Pi maupun laptop). Semua masukan dibuka
read-only; folder keluaran harus baru atau kosong.

  python3 garda_batch_audit.py --batch-dir ~/ids_server/batches/20261222-112555 \\
      --events events.jsonl --telemetry telemetry.jsonl --phase-rows phase_rows.csv \\
      --runs-dir ~/ids_server/runs --alerts wazuh_alerts.jsonl \\
      --pilot 20261222-100151-9dc7ac --out audit-20261222-112555 --xlsx

Definisi utama (semua detik relatif terhadap LABEL_CHANGED dos = mulai run):
  trafik_pertama_s           sampel pertama dengan packet_rate_pps > 5 di ESP32
  terkonfirmasi_s            DOS_CONFIRMED
  konfirmasi_dari_trafik_s   DOS_CONFIRMED - trafik_pertama (kebal "start lebih awal")
  auto_block_s               AUTO_BLOCK (nft memblokir penyerang)
  ids_pulih_s                RECOVERY_COMPLETE kasus itu
  durasi_blokir_s            observed_block_duration_seconds di BLOCK_EXPIRED
  request_lolos_*            dari baris [MONITOR] dos_attack.py (kumulatif tiap 5 s):
                             "sebelum blokir" = sukses pada baris monitor pertama
                             setelah AUTO_BLOCK (batas atas, ≤ 5 s sesudah blokir),
                             "setelah blokir" = total akhir dikurangi angka itu
"""
import argparse
import csv
import json
import math
import os
import re
import statistics
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

TZ = timezone(timedelta(hours=7))
T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262,
        10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131, 16: 2.120, 17: 2.110,
        18: 2.101, 19: 2.093, 20: 2.086, 25: 2.060, 30: 2.042}
MON_RE = re.compile(r"^\[(\d\d:\d\d:\d\d)\] \[MONITOR\] \S+ \| Total: (\d+) \| Sukses: (\d+) \| Gagal: (\d+)")
BLOCK_END = ("BLOCK_EXPIRED", "UNBLOCK_APPLIED", "BLOCK_NO_LONGER_ACTIVE")

STAT_METRICS = [
    ("trafik_pertama_s", "Trafik serangan pertama terlihat di ESP32 (s)"),
    ("terkonfirmasi_s", "Waktu konfirmasi DoS dari mulai (s)"),
    ("konfirmasi_dari_trafik_s", "Waktu konfirmasi dari trafik pertama (s)"),
    ("telegram_s", "Alert Telegram terkirim dari mulai (s)"),
    ("telegram_latensi_s", "Latensi kirim Telegram (s)"),
    ("wazuh_setelah_konfirmasi_s", "Alert Wazuh pertama setelah konfirmasi (s)"),
    ("auto_block_s", "Waktu blokir dari mulai (s)"),
    ("blokir_setelah_konfirmasi_s", "Blokir setelah konfirmasi (s)"),
    ("esp32_normal_s", "packet_rate ESP32 kembali < 5 dari mulai (s)"),
    ("ids_pulih_s", "IDS pulih (RECOVERY_COMPLETE) dari mulai (s)"),
    ("pulih_setelah_blokir_s", "IDS pulih setelah blokir (s)"),
    ("reset_pemulihan", "Hitungan pemulihan terputus oleh noise ML (kali)"),
    ("durasi_blokir_s", "Durasi blokir teramati (s)"),
    ("blokir_berakhir_setelah_serangan_s", "Blokir berakhir setelah serangan selesai (s)"),
    ("reset_k_saat_serangan", "K kembali ke 0 di tengah serangan sebelum konfirmasi (kali)"),
    ("request_lolos_sebelum_blokir", "Request penyerang sukses sebelum blokir"),
    ("request_lolos_setelah_blokir", "Request penyerang sukses setelah blokir"),
    ("request_gagal_sebelum_blokir", "Request penyerang gagal sebelum blokir"),
    ("laju_sukses_sebelum_blokir_rps", "Laju sukses penyerang sebelum blokir (req/s)"),
    ("esp32_cpu_median_serangan", "CPU ESP32 median, serangan sebelum blokir (%)"),
    ("esp32_cpu_median_setelah_blokir", "CPU ESP32 median, setelah blokir (%)"),
]


def fnum(v):
    if isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def rnd(x, n=2):
    return None if x is None else round(x, n)


def hhmmss(t):
    return datetime.fromtimestamp(t, TZ).strftime("%H:%M:%S") if t else ""


def t975(df):
    if df in T975:
        return T975[df]
    for k in sorted(T975):
        if k > df:
            return T975[k]
    return 1.96


def describe(vals):
    """n, rata-rata, SD (sampel), median, min, maks, CI 95 % berbasis t."""
    v = [x for x in vals if x is not None]
    n = len(v)
    if not n:
        return {"n": 0}
    out = {"n": n, "mean": statistics.fmean(v), "median": statistics.median(v), "min": min(v), "max": max(v)}
    if n > 1:
        sd = statistics.stdev(v)
        h = t975(n - 1) * sd / math.sqrt(n)
        out.update(sd=sd, ci95_low=out["mean"] - h, ci95_high=out["mean"] + h)
    return {k: rnd(x, 3) if isinstance(x, float) else x for k, x in out.items()}


def wilson(k, n, z=1.96):
    """Proporsi dan interval Wilson 95 % (dibatasi ke [0, 1])."""
    if not n:
        return None, None, None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def read_jsonl(path, lo, hi):
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            t = fnum(d.get("timestamp_unix"))
            if t is not None and lo <= t <= hi:
                d["_t"] = t
                out.append(d)
    out.sort(key=lambda d: d["_t"])
    return out


def parse_monitor(log_path, day):
    """[(epoch, total, sukses, gagal)] dari baris [MONITOR] dos_attack.py (kumulatif)."""
    rows = []
    try:
        with open(log_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = MON_RE.match(line.strip())
                if m:
                    hh, mm, ss = (int(x) for x in m.group(1).split(":"))
                    t = datetime(day.year, day.month, day.day, hh, mm, ss, tzinfo=TZ).timestamp()
                    rows.append((t, int(m.group(2)), int(m.group(3)), int(m.group(4))))
    except OSError:
        pass
    return rows


def first_monitor_after(mon, t):
    """Baris monitor pertama yang pasti dicetak pada/sesudah t.

    Jam di log dibulatkan ke bawah (detik penuh), jadi waktu cetak sebenarnya
    >= jam di log; syarat row[0] >= t menjamin baris itu sesudah blokir, sehingga
    angka suksesnya adalah batas atas request yang lolos sebelum blokir."""
    return next((row for row in mon if row[0] >= t), None)


def wazuh_time(ts):
    """'2026-12-22T04:54:21.918+0000' -> epoch."""
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (TypeError, ValueError):
        return None


def median_of(rows, key):
    v = [fnum(x.get(key)) for x in rows]
    v = [x for x in v if x is not None]
    return statistics.median(v) if v else None


# ---------------------------------------------------------------------------

def analyze_run(rid, group, valid, k_start, quiet, ev, tel, meta, log_path, alerts, next_start=None):
    r = {"kelompok": group, "run_id": rid, "sah": "ya" if valid else "tidak", "k_saat_mulai": k_start,
         "tenang_sebelum_s": quiet}
    st = next((e for e in ev if e.get("event_name") == "LABEL_CHANGED" and e.get("label") == "dos"
               and e.get("run_id") == rid), None)
    if st is None:
        r["catatan"] = "label dos tidak ditemukan"
        return r
    s = st["_t"]
    en = next((e for e in ev if e.get("event_name") == "LABEL_CHANGED" and e["_t"] > s), None)
    e_ = en["_t"] if en else s + 81
    lim = next_start if next_start else s + 1800
    r.update(mulai=hhmmss(s), selesai=hhmmss(e_), durasi_serangan_s=rnd(e_ - s))

    def first(name, lo, hi, case=None):
        return next((x for x in ev if x.get("event_name") == name and lo <= x["_t"] <= hi
                     and (case is None or x.get("case_id") == case)), None)

    conf = first("DOS_CONFIRMED", s, e_)
    case = conf.get("case_id") if conf else None
    ab = first("AUTO_BLOCK", s, e_)
    bcase = ab.get("case_id") if ab else case
    rec = first("RECOVERY_COMPLETE", s, lim, case) if case else None
    tele = first("TELEGRAM_ALERT_SENT", s, lim, case) if case else None
    tele_f = [x for x in ev if x.get("event_name") == "TELEGRAM_FOLLOWUP_SENT" and case and x.get("case_id") == case]
    tele_fail = [x for x in ev if x.get("event_name") in ("TELEGRAM_ALERT_FAILED", "TELEGRAM_GAVE_UP")
                 and case and x.get("case_id") == case]
    bend = next((x for x in ev if x.get("event_name") in BLOCK_END and x.get("case_id") == bcase
                 and s < x["_t"] <= lim), None) if bcase else None
    exts = [x for x in ev if x.get("event_name") == "BLOCK_EXTENDED" and x.get("case_id") == bcase
            and s <= x["_t"] <= (bend["_t"] if bend else lim)]
    held = [x for x in ev if x.get("event_name") == "DOS_CONFIRM_HELD" and s <= x["_t"] <= e_]

    rows = [x for x in tel if s <= x["_t"] <= e_]
    pre = [x for x in tel if s - 30 <= x["_t"] < s]
    pps = lambda x: fnum(x.get("packet_rate_pps")) or 0.0
    ml_dos = lambda x: x.get("rf_prediction") == "dos" and x.get("xgb_prediction") == "dos"
    first_traffic = next((x for x in rows if pps(x) > 5), None)
    first_ml = next((x for x in rows if ml_dos(x)), None)
    t_ab = ab["_t"] if ab else None
    t_conf = conf["_t"] if conf else None

    # K kembali ke 0 di tengah serangan (antara trafik pertama dan konfirmasi).
    k_resets = None
    if first_traffic and t_conf:
        seg = [x for x in rows if first_traffic["_t"] <= x["_t"] <= t_conf]
        k_resets = sum(1 for a, b in zip(seg, seg[1:])
                       if (fnum(a.get("attack_counter")) or 0) > 0 and (fnum(b.get("attack_counter")) or 0) == 0)
    # ESP32 kembali tenang setelah blokir: 4 sampel berturut-turut < 5 pps.
    esp_norm = None
    if t_ab:
        after = [x for x in tel if t_ab <= x["_t"] <= e_]
        for i in range(len(after)):
            win = after[i:i + 4]
            if len(win) == 4 and all(pps(y) < 5 for y in win):
                esp_norm = after[i]
                break
    # Hitungan pemulihan yang terputus (recovery_counter > 0 lalu kembali 0) sebelum pulih.
    rec_resets = None
    if t_ab and rec:
        seg = [x for x in tel if t_ab <= x["_t"] <= rec["_t"]]
        rec_resets = sum(1 for a, b in zip(seg, seg[1:])
                         if (fnum(a.get("recovery_counter")) or 0) > 0 and (fnum(b.get("recovery_counter")) or 0) == 0)

    r.update(
        trafik_pertama_s=rnd(first_traffic["_t"] - s) if first_traffic else None,
        ml_dos_pertama_s=rnd(first_ml["_t"] - s) if first_ml else None,
        ml_dos_sebelum_trafik="ya" if first_ml and first_traffic and first_ml["_t"] < first_traffic["_t"] else "tidak",
        terkonfirmasi_s=rnd(t_conf - s) if t_conf else None,
        konfirmasi_dari_trafik_s=rnd(t_conf - first_traffic["_t"]) if t_conf and first_traffic else None,
        reset_k_saat_serangan=k_resets,
        konfirmasi_ditahan=len(held),
        telegram_s=rnd(tele["_t"] - s) if tele else None,
        telegram_latensi_s=fnum(tele.get("delivery_latency_seconds")) if tele else None,
        telegram_percobaan=tele.get("attempts") if tele else None,
        telegram_followup=len(tele_f), telegram_gagal=len(tele_fail),
        auto_block_s=rnd(t_ab - s) if t_ab else None,
        blokir_setelah_konfirmasi_s=rnd(t_ab - t_conf) if t_ab and t_conf else None,
        pelanggaran_ke=fnum(ab.get("offender_strike")) if ab else None,
        blokir_awal_s=fnum(ab.get("block_duration_seconds")) if ab else None,
        esp32_normal_s=rnd(esp_norm["_t"] - s) if esp_norm else None,
        ids_pulih_s=rnd(rec["_t"] - s) if rec else None,
        pulih_setelah_blokir_s=rnd(rec["_t"] - t_ab) if rec and t_ab else None,
        reset_pemulihan=rec_resets,
        durasi_blokir_s=fnum(bend.get("observed_block_duration_seconds")) if bend else None,
        blokir_berakhir_setelah_serangan_s=rnd(bend["_t"] - e_) if bend else None,
        akhir_blokir=bend.get("event_name") if bend else None,
        perpanjangan=len(exts),
        perpanjangan_setelah_serangan=sum(1 for x in exts if x["_t"] > e_ + 2),
        xai_alasan=conf.get("xai_reason") if conf else None,
        case_id=case,
    )
    # Dampak di ESP32 (CPU) sebelum dan sesudah blokir.
    if t_ab:
        r["esp32_cpu_median_serangan"] = median_of([x for x in rows if first_traffic and first_traffic["_t"] <= x["_t"] < t_ab],
                                                   "esp32_cpu_load")
        r["esp32_cpu_median_setelah_blokir"] = median_of([x for x in rows if x["_t"] >= t_ab + 3], "esp32_cpu_load")
        r["rtt_median_serangan_ms"] = median_of([x for x in rows if x["_t"] < t_ab], "rtt_ms")
    # Kelengkapan telemetri di jendela run (±10 s).
    win = [x for x in tel if s - 10 <= x["_t"] <= e_ + 10]
    gaps = [b["_t"] - a["_t"] for a, b in zip(win, win[1:])]
    ivs = [fnum(x.get("interval_ms")) for x in rows if fnum(x.get("interval_ms"))]
    r.update(sampel_run=len(rows),
             jeda_maks_telemetri_s=rnd(max(gaps), 2) if gaps else None,
             jeda_lebih_2s=sum(1 for g in gaps if g > 2.0),
             interval_esp32_median_ms=rnd(statistics.median(ivs), 0) if ivs else None,
             interval_esp32_maks_ms=max(ivs) if ivs else None,
             comm_loss_sampel=sum(1 for x in rows if (fnum(x.get("communication_loss")) or 0) > 0))
    # Request penyerang dari log dos_attack.py dan runs/<id>.json.
    meta = meta or {}
    ok_total, fail_total = meta.get("requests_ok"), meta.get("requests_failed")
    r.update(request_sukses_total=ok_total, request_gagal_total=fail_total,
             rps_efektif=meta.get("rps_effective"), latensi_rata_ms=meta.get("latency_ms_avg"),
             metadata_run="ada" if meta else "tidak ada", log_monitor="tidak ada")
    mon = parse_monitor(log_path, datetime.fromtimestamp(s, TZ)) if log_path else []
    if mon:
        r["log_monitor"] = f"{len(mon)} baris"
    if mon and t_ab and ok_total is not None:
        row = first_monitor_after(mon, t_ab)
        if row:
            r.update(request_lolos_sebelum_blokir=row[2], request_gagal_sebelum_blokir=row[3],
                     request_lolos_setelah_blokir=ok_total - row[2],
                     laju_sukses_sebelum_blokir_rps=rnd(row[2] / (t_ab - s), 1) if t_ab > s else None)
    # Alert Wazuh untuk kasus ini.
    if alerts is not None:
        mine = [a for a in alerts if case and a["_case"] in (case, bcase)]
        counts = {}
        for a in mine:
            counts[a["_rule"]] = counts.get(a["_rule"], 0) + 1
        r["wazuh_rule"] = " ".join(f"{k}x{v}" for k, v in sorted(counts.items()))
        r["wazuh_mitre_t1499_002"] = "ya" if any("T1499.002" in json.dumps(a["_mitre"] or "") for a in mine) else "tidak"
        t_first = min((a["_t"] for a in mine), default=None)
        r["wazuh_setelah_konfirmasi_s"] = rnd(t_first - t_conf) if t_first and t_conf else None
    r["_s"], r["_e"], r["_pre"], r["_rows"] = s, e_, pre, rows
    return r


def ml_metrics(phase_rows, run_ids, lo, hi):
    """Recall per sampel sebelum blokir (run terpilih) dan FPR pada sampel normal antar-run."""
    att = [x for x in phase_rows if x["phase"] == "attack_pre_mitigation" and x["run_id"] in run_ids]
    nor = [x for x in phase_rows if x["phase"] == "normal" and lo <= float(x["timestamp_unix"]) <= hi]
    nor_clean = [x for x in nor if (fnum(x.get("delivered_pps")) or 0) < 1.0]
    preds = [
        ("RF", lambda x: x["rf_prediction"] == "dos"),
        ("XGBoost", lambda x: x["xgb_prediction"] == "dos"),
        ("RF dan XGB (dipakai IDS)", lambda x: x["rf_prediction"] == "dos" and x["xgb_prediction"] == "dos"),
        ("RF atau XGB", lambda x: x["rf_prediction"] == "dos" or x["xgb_prediction"] == "dos"),
        ("packet_rate > 5 (pembanding)", lambda x: (fnum(x.get("packet_rate_pps")) or 0) > 5),
    ]
    out = []
    for name, f in preds:
        tp = sum(1 for x in att if f(x))
        fp = sum(1 for x in nor if f(x))
        fpc = sum(1 for x in nor_clean if f(x))
        rec, rl, rh = wilson(tp, len(att))
        fpr, fl, fh = wilson(fp, len(nor))
        fprc, _, _ = wilson(fpc, len(nor_clean))
        prec = tp / (tp + fp) if tp + fp else None
        out.append({"model": name, "n_sampel_serangan": len(att), "tp": tp, "recall": rnd(rec, 4),
                    "recall_ci95_bawah": rnd(rl, 4), "recall_ci95_atas": rnd(rh, 4),
                    "n_sampel_normal": len(nor), "fp": fp, "fpr": rnd(fpr, 4),
                    "fpr_ci95_bawah": rnd(fl, 4), "fpr_ci95_atas": rnd(fh, 4),
                    "presisi": rnd(prec, 4),
                    "n_normal_tanpa_paket_penyerang": len(nor_clean), "fp_tanpa_paket_penyerang": fpc,
                    "fpr_tanpa_paket_penyerang": rnd(fprc, 4)})
    return out


# ---------------------------------------------------------------------------
# Penulis .xlsx minimal (library standar).

def _col(i):
    s = ""
    i += 1
    while i:
        i, rem = divmod(i - 1, 26)
        s = chr(65 + rem) + s
    return s


def _cell(ref, v, style):
    st = f' s="{style}"' if style else ""
    if v is None or v == "":
        return f'<c r="{ref}"{st}/>'
    if isinstance(v, bool):
        v = "ya" if v else "tidak"
    if isinstance(v, (int, float)) and math.isfinite(v):
        return f'<c r="{ref}"{st}><v>{v}</v></c>'
    return f'<c r="{ref}"{st} t="inlineStr"><is><t xml:space="preserve">{escape(str(v))}</t></is></c>'


def write_xlsx(path, sheets):
    """sheets: [(nama, [baris header], [[nilai...], ...])]. Header tebal dan dibekukan."""
    def sheet_xml(header, rows):
        widths = [max(len(str(h)), *(len(str(r[i])) if i < len(r) and r[i] is not None else 0 for r in rows))
                  for i, h in enumerate(header)]
        cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{min(60, max(8, w + 2))}" customWidth="1"/>'
                       for i, w in enumerate(widths))
        out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
               '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
               '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" state="frozen"/>'
               '</sheetView></sheetViews>', f"<cols>{cols}</cols>", "<sheetData>"]
        for ri, row in enumerate([header] + rows):
            cells = "".join(_cell(f"{_col(ci)}{ri + 1}", v, 1 if ri == 0 else 0) for ci, v in enumerate(row))
            out.append(f'<row r="{ri + 1}">{cells}</row>')
        out.append("</sheetData></worksheet>")
        return "".join(out)

    ct = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
          '<Default Extension="xml" ContentType="application/xml"/>',
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
          '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>']
    ct += [f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" '
           'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
           for i in range(len(sheets))]
    ct.append("</Types>")
    wb = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
          '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>']
    wb += [f'<sheet name="{escape(name[:31])}" sheetId="{i + 1}" r:id="rId{i + 1}"/>' for i, (name, _, _) in enumerate(sheets)]
    wb.append("</sheets></workbook>")
    rels = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">']
    rels += [f'<Relationship Id="rId{i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
             f'Target="worksheets/sheet{i + 1}.xml"/>' for i in range(len(sheets))]
    rels.append(f'<Relationship Id="rId{len(sheets) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>')
    rels.append("</Relationships>")
    styles = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
              '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
              '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
              '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
              '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
              '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
              '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
              '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
              '</styleSheet>')
    root = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>')
    with zipfile.ZipFile(path, "x", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "".join(ct))
        z.writestr("_rels/.rels", root)
        z.writestr("xl/workbook.xml", "".join(wb))
        z.writestr("xl/_rels/workbook.xml.rels", "".join(rels))
        z.writestr("xl/styles.xml", styles)
        for i, (_, header, rows) in enumerate(sheets):
            z.writestr(f"xl/worksheets/sheet{i + 1}.xml", sheet_xml(header, rows))


# ---------------------------------------------------------------------------

def load_meta(runs_dir, rid):
    try:
        with open(os.path.join(os.path.expanduser(runs_dir), f"{rid}.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def load_alerts(path):
    alerts = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            t = wazuh_time(d.get("timestamp"))
            if t is None:
                continue
            rule = d.get("rule") or {}
            data = d.get("data") or {}
            alerts.append({"_t": t, "_rule": rule.get("id"), "_mitre": rule.get("mitre"),
                           "_case": data.get("case_id"), "_desc": rule.get("description", "")})
    return alerts


def write_csv(path, cols, rows):
    with open(path, "x", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in cols})


def main(argv=None):
    p = argparse.ArgumentParser(description="Audit batch garda-repeat-runs (hanya membaca).")
    p.add_argument("--batch-dir", required=True)
    p.add_argument("--events", required=True)
    p.add_argument("--telemetry", required=True)
    p.add_argument("--phase-rows", required=True)
    p.add_argument("--runs-dir", required=True)
    p.add_argument("--alerts", default="", help="JSONL alert Wazuh (opsional)")
    p.add_argument("--pilot", action="append", default=[], help="run_id pilot di luar batch (boleh berulang)")
    p.add_argument("--out", required=True)
    p.add_argument("--xlsx", action="store_true", help="tulis juga audit_batch.xlsx")
    a = p.parse_args(argv)
    if os.path.exists(a.out) and os.listdir(a.out):
        sys.exit(f"Folder keluaran tidak kosong: {a.out}")

    with open(os.path.join(a.batch_dir, "summary.csv"), encoding="utf-8") as f:
        batch = [x for x in csv.DictReader(f) if x.get("run_id")]
    if not batch:
        sys.exit("summary.csv batch kosong")
    with open(a.phase_rows, encoding="utf-8") as f:
        phase_rows = list(csv.DictReader(f))
    lo = float(phase_rows[0]["timestamp_unix"]) if phase_rows else 0.0
    hi = float(phase_rows[-1]["timestamp_unix"]) if phase_rows else 0.0
    ev = read_jsonl(a.events, lo - 20000, hi + 3600)
    tel = read_jsonl(a.telemetry, lo - 20000, hi + 3600)
    alerts = load_alerts(a.alerts) if a.alerts else None

    starts = {}
    for e in ev:
        if e.get("event_name") == "LABEL_CHANGED" and e.get("label") == "dos" and e.get("run_id"):
            starts.setdefault(e["run_id"], e["_t"])
    ordered = sorted(starts.values())

    def next_start(rid):
        s = starts.get(rid)
        return next((t for t in ordered if s is not None and t > s), None)

    runs = []
    for x in batch:
        runs.append(analyze_run(x["run_id"], "batch", x.get("sah") == "ya", fnum(x.get("k_saat_mulai")),
                                fnum(x.get("tenang_sebelum_s")), ev, tel, load_meta(a.runs_dir, x["run_id"]),
                                os.path.join(a.batch_dir, x["log"]) if x.get("log") else None, alerts,
                                next_start(x["run_id"])))
    for rid in a.pilot:
        runs.append(analyze_run(rid, "pilot", True, None, None, ev, tel, load_meta(a.runs_dir, rid), None, alerts,
                                next_start(rid)))
    for i, r in enumerate(runs):
        r["no"] = i + 1 if r["kelompok"] == "batch" else f"P{i + 1 - len(batch)}"

    os.makedirs(a.out, exist_ok=True)
    cols = ["no"]
    for r in runs:
        cols += [k for k in r if not k.startswith("_") and k not in cols]
    write_csv(os.path.join(a.out, "per_run.csv"), cols, runs)

    groups = {
        "batch_sah": [r for r in runs if r["kelompok"] == "batch" and r["sah"] == "ya"],
        "batch_semua": [r for r in runs if r["kelompok"] == "batch"],
        "pilot": [r for r in runs if r["kelompok"] == "pilot"],
    }
    stats = {g: {m: describe([fnum(r.get(m)) for r in rs]) for m, _ in STAT_METRICS} for g, rs in groups.items()}
    stat_rows = []
    for m, label in STAT_METRICS:
        for g in groups:
            d = stats[g][m]
            stat_rows.append({"metrik": m, "keterangan": label, "kelompok": g, **d})
    write_csv(os.path.join(a.out, "stats.csv"),
              ["metrik", "keterangan", "kelompok", "n", "mean", "sd", "median", "min", "max", "ci95_low", "ci95_high"],
              stat_rows)

    b_all = groups["batch_semua"]
    b_lo = min(r["_s"] for r in b_all if "_s" in r) - 600
    b_hi = max(r["_e"] for r in b_all if "_e" in r) + 300
    ml = {g: ml_metrics(phase_rows, {r["run_id"] for r in groups[g]}, b_lo, b_hi) for g in ("batch_sah", "batch_semua")}
    ml_rows = [dict(kelompok=g, **row) for g, rows in ml.items() for row in rows]
    write_csv(os.path.join(a.out, "ml_metrics.csv"), list(ml_rows[0].keys()), ml_rows)

    # Alarm palsu tingkat sistem pada periode normal antar-run (di luar [mulai, selesai + 150 s]).
    busy = [(r["_s"] - 1, r["_e"] + 150) for r in runs if "_s" in r]
    in_run = lambda t: any(x <= t <= y for x, y in busy)
    normal_rows = [x for x in phase_rows if x["phase"] == "normal" and b_lo <= float(x["timestamp_unix"]) <= b_hi]
    normal_s = 0.0
    for a_, b_ in zip(normal_rows, normal_rows[1:]):
        d = float(b_["timestamp_unix"]) - float(a_["timestamp_unix"])
        if d < 5:
            normal_s += d
    false_conf = [e for e in ev if e.get("event_name") == "DOS_CONFIRMED" and b_lo <= e["_t"] <= b_hi and not in_run(e["_t"])]
    false_block = [e for e in ev if e.get("event_name") == "AUTO_BLOCK" and b_lo <= e["_t"] <= b_hi and not in_run(e["_t"])]
    held_out = [e for e in ev if e.get("event_name") == "DOS_CONFIRM_HELD" and b_lo <= e["_t"] <= b_hi and not in_run(e["_t"])]
    hours = normal_s / 3600.0
    k_noise = [fnum(x.get("attack_counter")) or 0 for x in normal_rows]
    xs = [(fnum(r.get("auto_block_s")), fnum(r.get("request_lolos_sebelum_blokir"))) for r in b_all]
    xs = [(x, y) for x, y in xs if x is not None and y is not None]
    corr = statistics.correlation([x for x, _ in xs], [y for _, y in xs]) if len(xs) > 2 else None
    poll_err = [e for e in ev if e.get("event_name") == "TELEGRAM_POLL_ERROR" and b_lo <= e["_t"] <= b_hi]
    system = {
        "jendela": f"{hhmmss(b_lo)}-{hhmmss(b_hi)}",
        "durasi_normal_antar_run_jam": rnd(hours, 3),
        "konfirmasi_palsu": len(false_conf), "blokir_palsu": len(false_block), "konfirmasi_ditahan_gate": len(held_out),
        "batas_atas_alarm_palsu_per_jam_95": rnd(3.0 / hours, 2) if hours and not false_conf else None,
        "sampel_normal": len(normal_rows),
        "sampel_normal_K_ge_1": sum(1 for k in k_noise if k >= 1),
        "K_maks_saat_normal": max(k_noise) if k_noise else None,
        "korelasi_waktu_blokir_vs_request_lolos": rnd(corr, 3),
        "telegram_poll_error": len(poll_err),
    }
    with open(os.path.join(a.out, "summary.json"), "x", encoding="utf-8") as f:
        json.dump({"stats": stats, "ml": ml, "sistem": system}, f, indent=2, ensure_ascii=False)

    with open(os.path.join(a.out, "timeline_runs.txt"), "x", encoding="utf-8") as f:
        for r in runs:
            if "_s" not in r:
                continue
            f.write(f"=== run {r['no']} {r['run_id']} sah={r['sah']} konfirmasi={r.get('terkonfirmasi_s')} "
                    f"blokir={r.get('auto_block_s')}\n")
            stop = (fnum(r.get("auto_block_s")) or 30) + 1
            for x in [y for y in r["_pre"] if y["_t"] >= r["_s"] - 5] + r["_rows"]:
                t = x["_t"] - r["_s"]
                if t > stop:
                    break
                f.write(f"  {t:+7.2f}  {str(x.get('final_state', '')):<24} K={x.get('attack_counter')!s:<3} "
                        f"rf={x.get('rf_prediction')!s:<6} xgb={x.get('xgb_prediction')!s:<6} "
                        f"pps={x.get('packet_rate_pps')!s:<7} int={x.get('interval_ms')!s:<5} "
                        f"rtt={x.get('rtt_ms')!s:<5} jit={x.get('jitter_ms')!s:<5} flow={x.get('flow_pps')}\n")

    if a.xlsx:
        sys_rows = [[k, v] for k, v in system.items()]
        write_xlsx(os.path.join(a.out, "audit_batch.xlsx"), [
            ("per_run", cols, [[r.get(k) for k in cols] for r in runs]),
            ("statistik", ["metrik", "keterangan", "kelompok", "n", "mean", "sd", "median", "min", "max", "ci95_low", "ci95_high"],
             [[s.get(k) for k in ("metrik", "keterangan", "kelompok", "n", "mean", "sd", "median", "min", "max",
                                  "ci95_low", "ci95_high")] for s in stat_rows]),
            ("ml_per_sampel", list(ml_rows[0].keys()), [list(x.values()) for x in ml_rows]),
            ("sistem", ["butir", "nilai"], sys_rows),
        ])
    print(f"[OK] {len(runs)} run -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
