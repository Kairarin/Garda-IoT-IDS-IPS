#!/usr/bin/env python3
"""GARDA-IoT · dashboard Wazuh v3 · tampilan "Kokpit" (biru es, gelap, tenang, presisi).

Kokpit (penyempurnaan v3, desember 2026):
  - header TSVB Markdown dengan tombol "Unduh laporan" (menggantikan bilah
    markdown "Laporan & Log") -> /api/garda-reports/ (plugin gardaReports);
  - status 5 kartu: status IDS + strip keadaan per menit, counter stateful
    berbentuk cincin, IPS (masuk/dibuang/blokir), ensemble ML + batang
    RF∧XGB per menit, link ESP32 -> Pi + sparkline 5 menit;
  - telemetri 2×2 (packet rate, RTT, interval, jitter) dengan pita DoS /
    pemulihan, nilai sekarang, maks/median, kursor sinkron di 4 grafik;
  - statistik 4×2 + respons median per insiden (dihubungkan lewat case_id);
  - analisis ancaman: XAI | MITRE di atas, tangga durasi blokir di bawah;
  - ungu = blokir/IPS di semua panel; angka & tanggal format Indonesia.

Prinsip desain v3 (menggantikan v2 yang terlalu "neon"):
  - satu warna aksen (biru es) untuk data dan elemen UI; warna status
    (hijau/kuning/oranye/merah) HANYA untuk arti status, selalu dengan teks;
  - tanpa glow, gradien, titik berkedip, ornamen sudut, atau garis putus;
  - garis rambut 1 px, grid tipis, angka monospace (Roboto Mono, bawaan
    Wazuh Dashboard) di tabel/sumbu, Inter UI untuk label;
  - jujur soal near real-time: umur data, latensi Pi->Wazuh terukur
    (p50/p95), dan interval refresh ditampilkan;
  - setiap teks dinamis memakai lebar terhitung (monospace 0.6 em) atau
    `limit`, dan diuji otomatis terhadap tabrakan/terpotong (render_v3.py).

Tambahan fitur 1-3 (XAI, blokir bertingkat, MITRE ATT&CK):
  - panel baru "Analisis ancaman": alasan deteksi XAI (porsi kontribusi SHAP
    per fitur) untuk insiden terakhir, hitungan tag MITRE ATT&CK (ICS T0814,
    Enterprise T1499.002) + D3FEND D3-ITF, dan tangga durasi blokir pelaku
    berulang (60 s -> 10 mnt -> 1 jam);
  - kartu IPS menampilkan durasi blokir aktif + pelanggaran ke-n;
  - log insiden & timeline memuat alasan XAI, durasi blokir, OFFENDER_RESET.

Keluaran:
  out3/garda_dashboard_v3.ndjson   saved objects (Saved Objects > Import)
  out3/specs/*.json                spesifikasi Vega per panel
"""
import json
import os
import sys
from urllib.parse import quote as _q

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out3")

# ------------------------------------------------------------------ token
BG = "#0b111b"        # permukaan panel
CARD = "#111a27"      # kartu / lajur
CARD2 = "#0e1622"     # lajur selang-seling, baris tabel genap
LINE = "#223147"      # garis rambut / border
GRID = "#18243556"    # grid (dengan alpha)
GRIDS = "#1a2638"     # grid solid
INK = "#e4edf8"       # teks utama
INK2 = "#93a3b8"      # teks sekunder
INK3 = "#5f6f84"      # teks tersier / sumbu
ACC = "#7cc4fa"       # aksen biru es (data + UI)
ACC2 = "#3e8fd8"      # aksen gelap (isian)
DATA = "#a8d8ff"      # angka/data di tabel (biru muda)
OFF = "#1c2a3d"       # segmen kosong
# status (tetap, hanya untuk arti status)
GOOD = "#2fb35a"
WARN = "#f2b33d"
SERI = "#f08a5d"
CRIT = "#e5484d"
INFO = "#4f9cf0"      # pemulihan / informasi
MUTE = "#7c8797"
BLOCK = "#8b7cf6"     # blokir / IPS (ungu)
BLOCK_HI = "#b7acff"
BLOCK_DIM = "#4a4380"
BLOCK_BG = "#8b7cf624"

SANS = "Inter UI, Inter, -apple-system, Segoe UI, Helvetica, Arial, sans-serif"
MONO = "Roboto Mono, Menlo, Consolas, monospace"
MW = 0.6  # lebar karakter Roboto Mono = 0.6 em

TF = {"range": {"timestamp": {"%timefilter%": True}}}
INDEX = "wazuh-alerts-*"

STATES = ["NORMAL", "SUSPICIOUS", "UNDER MONITORING", "CONFIRMED DOS ATTACK",
          "DOS ATTACK IN PROGRESS", "RECOVERY MONITORING", "ML NOT READY"]
STATE_COL = [GOOD, WARN, SERI, CRIT, CRIT, INFO, MUTE]
STATE_LINES = {  # tampilan 1-2 baris di kartu status
    "NORMAL": ["NORMAL"], "SUSPICIOUS": ["SUSPICIOUS"],
    "UNDER MONITORING": ["UNDER", "MONITORING"],
    "CONFIRMED DOS ATTACK": ["DOS", "CONFIRMED"],
    "DOS ATTACK IN PROGRESS": ["DOS ATTACK", "IN PROGRESS"],
    "RECOVERY MONITORING": ["RECOVERY", "MONITORING"],
    "ML NOT READY": ["ML", "NOT READY"],
}
STATE_SHORT = {
    "NORMAL": "NORMAL", "SUSPICIOUS": "SUSPICIOUS", "UNDER MONITORING": "MONITORING",
    "CONFIRMED DOS ATTACK": "DOS CONFIRMED", "DOS ATTACK IN PROGRESS": "DOS IN PROGRESS",
    "RECOVERY MONITORING": "RECOVERY", "ML NOT READY": "ML NOT READY",
}


# ------------------------------------------------------------------ helper
def v(x):
    """literal -> {"value"}; string diawali '=' -> {"signal"}."""
    if isinstance(x, str) and x.startswith("="):
        return {"signal": x[1:]}
    return {"value": x}


def arr(xs):
    return "[" + ",".join(json.dumps(x) if not isinstance(x, str) else "'%s'" % x for x in xs) + "]"


def lookup(key_expr, keys, vals, default):
    """indexof-lookup: vals[keys.indexOf(key)] atau default."""
    return "(indexof(%s, %s) >= 0 ? %s[indexof(%s, %s)] : %s)" % (
        arr(keys), key_expr, arr(vals), arr(keys), key_expr, default)


def state_col(expr):
    return lookup(expr, STATES, STATE_COL, "'%s'" % MUTE)


def mono_w(len_expr, size):
    return "(%s) * %s" % (len_expr, MW * size)


def T(x, y, txt, size=11, color=INK2, weight=400, align="left", baseline="alphabetic",
      font=SANS, limit=None, opacity=None, name=None, data=None, tooltip=None, line_h=None):
    enc = {"x": v(x), "y": v(y), "text": {"signal": txt}, "fontSize": v(size), "fill": v(color),
           "fontWeight": v(weight), "align": v(align), "baseline": v(baseline), "font": v(font)}
    if limit is not None:
        enc["limit"] = v(limit)
    if opacity is not None:
        enc["opacity"] = v(opacity)
    if tooltip is not None:
        enc["tooltip"] = {"signal": tooltip}
    if line_h is not None:
        enc["lineHeight"] = v(line_h)
    m = {"type": "text", "encode": {"update": enc}}
    if name:
        m["name"] = name
    if data:
        m["from"] = {"data": data}
    return m


def R(x, y, w, h, fill, opacity=None, stroke=None, radius=None, data=None, tooltip=None, name=None):
    enc = {"x": v(x), "y": v(y), "width": v(w), "height": v(h), "fill": v(fill)}
    if opacity is not None:
        enc["opacity"] = v(opacity)
    if stroke is not None:
        enc["stroke"] = v(stroke)
        enc["strokeWidth"] = v(1)
    if radius is not None:
        enc["cornerRadius"] = v(radius)
    if tooltip is not None:
        enc["tooltip"] = {"signal": tooltip}
    m = {"type": "rect", "encode": {"update": enc}}
    if data:
        m["from"] = {"data": data}
    if name:
        m["name"] = name
    return m


def dot(x, y, color, size=36, data=None, shape="circle", opacity=None):
    enc = {"x": v(x), "y": v(y), "size": v(size), "shape": v(shape), "fill": v(color)}
    if opacity is not None:
        enc["opacity"] = v(opacity)
    m = {"type": "symbol", "encode": {"update": enc}}
    if data:
        m["from"] = {"data": data}
    return m


def hline(x, x2, y, color=LINE, width=1, data=None, opacity=None):
    enc = {"x": v(x), "x2": v(x2), "y": v(y), "stroke": v(color), "strokeWidth": v(width)}
    if opacity is not None:
        enc["opacity"] = v(opacity)
    m = {"type": "rule", "encode": {"update": enc}}
    if data:
        m["from"] = {"data": data}
    return m


def dur(x):
    """Ekspresi Vega: detik -> '60 s' / '10 mnt' / '1 jam' / '1 jam 30 mnt' (< 120 s tetap detik)."""
    n = "toNumber(%s)" % x
    return ("(%(n)s >= 3600 ? floor(%(n)s / 3600) + ' jam' + (%(n)s %% 3600 >= 60 ? ' ' + floor((%(n)s %% 3600) / 60) + ' mnt' : '') : "
            "(%(n)s >= 120 ? floor(%(n)s / 60) + ' mnt' + (%(n)s %% 60 ? ' ' + (%(n)s %% 60) + ' s' : '') : round(%(n)s) + ' s'))") % {"n": n}


def tf_bounds():
    """Batas time picker dashboard ({%timefilter%: min/max}) lewat agregasi date_range,
    agar sumbu waktu = rentang yang dipilih (bukan sekadar rentang data)."""
    return dict(name="tf", **es({"size": 0, "aggs": {"r": {"date_range": {"field": "timestamp", "ranges": [
        {"from": {"%timefilter%": "min"}, "to": {"%timefilter%": "max"}}]}}}}, prop="aggregations.r.buckets"))


TF_SIGNALS = [
    {"name": "tfMin", "update": "length(data('tf')) && isValid(data('tf')[0].from) ? data('tf')[0].from : null"},
    {"name": "tfMax", "update": "length(data('tf')) && isValid(data('tf')[0].to) ? data('tf')[0].to : null"},
]

YLAB = ("abs(datum.value) >= 1000 ? format(datum.value / 1000, '.1~f') + 'k' : "
        "format(datum.value, abs(datum.value) < 10 && datum.value != 0 ? '.2~f' : ',.0f')")


LOCALE_ID = {  # angka 1.234,5 dan tanggal "22 Des"
    "number": {"decimal": ",", "thousands": ".", "grouping": [3], "currency": ["Rp", ""]},
    "time": {"dateTime": "%A, %e %B %Y %H.%M.%S", "date": "%d/%m/%Y", "time": "%H.%M.%S", "periods": ["AM", "PM"],
             "days": ["Minggu", "Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu"],
             "shortDays": ["Min", "Sen", "Sel", "Rab", "Kam", "Jum", "Sab"],
             "months": ["Januari", "Februari", "Maret", "April", "Mei", "Juni", "Juli", "Agustus", "September", "Oktober",
                        "November", "Desember"],
             "shortMonths": ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]},
}


def es(body, prop="hits.hits"):
    return {"url": {"index": INDEX, "body": body}, "format": {"property": prop}}


def base(desc, padding=None):
    return {
        "$schema": "https://vega.github.io/schema/vega/v5.json",
        "description": desc,
        "autosize": {"type": "fit", "contains": "padding"},
        "padding": padding if padding is not None else {"left": 10, "right": 10, "top": 10, "bottom": 8},
        "background": BG,
        "config": {"text": {"font": SANS}, "axis": {"labelFont": MONO, "titleFont": SANS}, "locale": LOCALE_ID},
    }


def rooted(s):
    """Semua mark dalam satu grup ber-clip seukuran view. Tanpa ini autosize=fit
    di OSD bisa terus mengecilkan lebar sampai 0 bila satu mark melewati tepi."""
    s["marks"] = [{"type": "group", "name": "hud", "clip": True,
                   "encode": {"update": {"x": {"value": 0}, "y": {"value": 0},
                                         "width": {"signal": "width"}, "height": {"signal": "height"}}},
                   "marks": s["marks"]}]
    return s


def header(title, right_txt=None, sub=None, right_limit="width * 0.55"):
    marks = [T(0, 13, "'%s'" % title, 12, INK, 600, name="title")]
    if right_txt:
        marks.append(T("=width", 13, right_txt, 10.5, INK2, 400, align="right", font=MONO,
                       limit="=" + right_limit, name="hdr_right"))
    if sub:
        marks.append(T(0, 30, sub, 10, INK3, 400, font=MONO, limit="=width", name="hdr_sub"))
    return marks


SHORT_TITLE = {"STATUS IDS": "IDS", "COUNTER STATEFUL": "COUNTER", "IPS · NFTABLES": "IPS", "SUMBER TRAFIK": "SUMBER",
               "ENSEMBLE ML": "ML", "LINK ESP32 → PI": "LINK"}


# ======================================================================
# 1) Status langsung · Kokpit (5 kartu: status + strip per menit, counter
#    cincin, IPS, ensemble ML + batang per menit, link + sparkline)
# ======================================================================
STATE_DESC = {
    "NORMAL": "Tidak ada serangan aktif", "SUSPICIOUS": "Pola mencurigakan, belum serangan",
    "UNDER MONITORING": "Anomali ML sedang dipantau", "CONFIRMED DOS ATTACK": "Serangan DoS terkonfirmasi",
    "DOS ATTACK IN PROGRESS": "Serangan DoS sedang berlangsung", "RECOVERY MONITORING": "Menunggu ESP32 pulih",
    "ML NOT READY": "Model ML belum siap",
}
STRIP_MAX = 60   # sel strip status maksimum (1 sel = 1 menit)
ML_N = 15        # batang ML (1 batang = 1 menit)
PM_KEYS = ["n", "dos", "blk", "rec", "ml", "eD", "eB", "eF"]


def per_minute():
    """Hitungan per menit untuk strip status, DoS/blokir dan batang ML. Agregasi
    composite (desc, size 61) agar jumlah bucket tetap kecil berapa pun rentang
    waktunya (date_histogram biasa bisa melewati search.max_buckets)."""
    tel = {"term": {"rule.id": "100151"}}

    def ev(*names):
        return {"terms": {"data.event_name": list(names)}}
    flt = {
        "n": tel,
        "dos": {"bool": {"must": [tel, {"terms": {"data.final_state": ["CONFIRMED DOS ATTACK", "DOS ATTACK IN PROGRESS"]}}]}},
        "blk": {"bool": {"must": [tel, {"term": {"data.block_active": "true"}}]}},
        "rec": {"bool": {"must": [tel, {"term": {"data.final_state": "RECOVERY MONITORING"}}]}},
        "ml": {"bool": {"must": [tel, {"term": {"data.rf_prediction": "dos"}}, {"term": {"data.xgb_prediction": "dos"}}]}},
        "eD": ev("DOS_CONFIRMED"), "eB": ev("AUTO_BLOCK"), "eF": ev("AUTO_BLOCK_FAILED"),
    }
    body = {"size": 0, "query": {"bool": {"must": [{"term": {"rule.groups": "garda_iot"}}, TF]}},
            "aggs": {"m": {"composite": {"size": STRIP_MAX + 1, "sources": [
                {"m": {"date_histogram": {"field": "timestamp", "fixed_interval": "1m", "order": "desc"}}}]},
                "aggs": {"f": {"filters": {"filters": flt}}}}}}
    tr = [{"type": "formula", "as": "mk", "expr": "datum.key.m"}]
    tr += [{"type": "formula", "as": k, "expr": "datum.f.buckets.%s.doc_count" % k} for k in PM_KEYS]
    return dict(name="pm", **es(body, prop="aggregations.m.buckets"), transform=tr)


def spec_status():
    s = base("GARDA-IoT · status langsung (Kokpit)")
    s["data"] = [
        tf_bounds(),
        dict(name="latest", **es({
            "size": 1, "query": {"bool": {"must": [{"term": {"rule.id": "100151"}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}], "_source": ["timestamp", "data"]}),
            transform=[{"type": "formula", "as": "d", "expr": "datum._source.data"},
                       {"type": "formula", "as": "t", "expr": "toDate(datum._source.data.timestamp || datum._source.timestamp)"}]),
        dict(name="blk", **es({
            "size": 1, "query": {"bool": {"must": [
                {"terms": {"data.event_name": ["AUTO_BLOCK", "BLOCK_EXTENDED", "BLOCK_EXPIRED", "UNBLOCK_APPLIED",
                                               "IGNORE_APPLIED"]}},
                {"term": {"rule.groups": "garda_iot"}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.event_name", "data.src_ip", "data.dropped_pps",
                        "data.block_duration_seconds", "data.new_timeout_seconds", "data.offender_strike"]})),
        dict(name="lastc", **es({
            "size": 1, "query": {"bool": {"must": [{"term": {"rule.groups": "garda_iot"}},
                                                    {"term": {"data.event_name": "DOS_CONFIRMED"}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}], "_source": ["timestamp", "data.timestamp", "data.src_ip"]}),
            transform=[{"type": "formula", "as": "t", "expr": "toDate(datum._source.data.timestamp || datum._source.timestamp)"}]),
        per_minute(),
        # satu sel per menit, menit terakhir di kanan; menit tanpa data tetap tampil (abu)
        {"name": "cells", "transform": [
            {"type": "sequence", "start": 0, "stop": {"signal": "nStrip"}},
            {"type": "formula", "as": "i", "expr": "datum.data"},
            {"type": "formula", "as": "back", "expr": "nStrip - 1 - datum.data"},
            {"type": "formula", "as": "mk", "expr": "endM - datum.back * 60000"},
            {"type": "lookup", "from": "pm", "key": "mk", "fields": ["mk"], "values": PM_KEYS, "default": 0},
            {"type": "formula", "as": "k", "expr": "datum.dos > 0 ? 'dos' : (datum.blk > 0 ? 'blk' : (datum.rec > 0 ? 'rec' : (datum.n > 0 ? 'ok' : 'na')))"},
            {"type": "formula", "as": "tip", "expr": "{'Menit': timeFormat(datum.mk, '%H:%M'), 'Sampel telemetri': datum.n, 'Sampel DoS aktif': datum.dos, 'Sampel diblokir': datum.blk, 'Sampel pemulihan': datum.rec, 'DoS terkonfirmasi': datum.eD, 'Auto block': datum.eB}"}]},
        {"name": "stripSum", "source": "cells", "transform": [
            {"type": "aggregate", "ops": ["sum", "sum", "sum"], "fields": ["eD", "eB", "eF"], "as": ["d", "b", "f"]}]},
        {"name": "mlb", "source": "cells", "transform": [
            {"type": "filter", "expr": "datum.back < nMl"},
            {"type": "formula", "as": "j", "expr": "nMl - 1 - datum.back"}]},
        dict(name="spark", **es({
            "size": 450, "query": {"bool": {"must": [{"term": {"rule.id": "100151"}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.timestamp", "data.rtt_ms", "data.interval_ms", "data.jitter_ms", "data.packet_rate_pps"]}),
            transform=[
                {"type": "formula", "as": "t", "expr": "toDate(datum._source.data.timestamp || datum._source.timestamp)"},
                {"type": "formula", "as": "rtt", "expr": "toNumber(datum._source.data.rtt_ms)"},
                {"type": "formula", "as": "interval", "expr": "toNumber(datum._source.data.interval_ms)"},
                {"type": "formula", "as": "jitter", "expr": "toNumber(datum._source.data.jitter_ms)"},
                {"type": "formula", "as": "pps", "expr": "toNumber(datum._source.data.packet_rate_pps)"},
                {"type": "filter", "expr": "isValid(datum.t) && L && datum.t >= L.t - 300000"}]),
        {"name": "sparkF", "source": "spark", "transform": [
            {"type": "fold", "fields": ["rtt", "interval", "jitter", "pps"], "as": ["key", "value"]},
            {"type": "filter", "expr": "isValid(datum.value) && isFinite(datum.value)"},
            {"type": "formula", "as": "idx", "expr": "indexof(['rtt', 'interval', 'jitter', 'pps'], datum.key)"},
            {"type": "collect", "sort": {"field": "t"}}]},
        {"name": "segR", "transform": [{"type": "sequence", "start": 0, "stop": {"signal": "recThr"}}]},
        {"name": "segI", "transform": [{"type": "sequence", "start": 0, "stop": {"signal": "ipsThr"}}]},
        {"name": "legend", "values": [{"t": "normal", "c": GOOD}, {"t": "DoS", "c": CRIT}, {"t": "pemulihan", "c": INFO},
                                      {"t": "diblokir", "c": BLOCK}, {"t": "tanpa data", "c": OFF}],
         "transform": [{"type": "window", "ops": ["row_number"], "as": ["i"]},
                       {"type": "formula", "as": "w", "expr": "length(datum.t) * 5.6 + 22"},
                       {"type": "window", "sort": {"field": "i"}, "ops": ["sum"], "fields": ["w"], "as": ["cum"], "frame": [None, 0]},
                       {"type": "formula", "as": "off", "expr": "datum.cum - datum.w"},
                       {"type": "filter", "expr": "datum.cum - 8 <= iw0"}]},
        {"name": "mini", "values": [{"i": 0, "cap": "RTT", "f": "rtt_ms", "unit": "ms", "fmt": ",.0f"},
                                    {"i": 1, "cap": "INTERVAL", "f": "interval_ms", "unit": "ms", "fmt": ",.0f"},
                                    {"i": 2, "cap": "JITTER", "f": "jitter_ms", "unit": "ms", "fmt": ",.0f"},
                                    {"i": 3, "cap": "PAKET", "f": "packet_rate_pps", "unit": "pps", "fmt": ",.1f"}],
         "transform": [{"type": "formula", "as": "val", "expr": "L ? format(toNumber(D[datum.f]) || 0, datum.fmt) : '–'"},
                       {"type": "formula", "as": "cx", "expr": "14 + (datum.i % 2) * (lw2 + 14)"},
                       {"type": "formula", "as": "cy", "expr": "38 + floor(datum.i / 2) * miniH"}]},
    ]
    lines_expr = "(indexof(%s, state) >= 0 ? [%s][indexof(%s, state)] : [state])" % (
        arr(list(STATE_LINES)), ",".join(arr(x) for x in STATE_LINES.values()), arr(list(STATE_LINES)))
    s["signals"] = TF_SIGNALS + [
        {"name": "tick", "init": "now()", "on": [{"events": "timer{1000}", "update": "now()"}]},
        {"name": "L", "update": "length(data('latest')) ? data('latest')[0] : null"},
        {"name": "D", "update": "L ? L.d : {}"},
        {"name": "B", "update": "length(data('blk')) ? data('blk')[0]._source.data : {}"},
        {"name": "C", "update": "length(data('lastc')) ? data('lastc')[0] : null"},
        {"name": "state", "update": "L ? (D.final_state || 'UNKNOWN') : 'NO DATA'"},
        {"name": "stCol", "update": state_col("state")},
        {"name": "stLines", "update": lines_expr},
        {"name": "stMax", "update": "length(stLines) > 1 ? max(length(stLines[0]), length(stLines[1])) : length(stLines[0])"},
        {"name": "stDesc", "update": lookup("state", list(STATE_DESC), list(STATE_DESC.values()), "'Belum ada telemetri di rentang ini'")},
        {"name": "age", "update": "L ? max(0, round((tick - L.t) / 1000)) : -1"},
        {"name": "freshCol", "update": "age < 0 ? '%s' : (age <= 15 ? '%s' : (age <= 120 ? '%s' : '%s'))" % (MUTE, GOOD, WARN, CRIT)},
        {"name": "freshTxt", "update": "age < 0 ? 'belum ada data' : ('data ' + (age < 120 ? age + ' s' : (age < 7200 ? round(age / 60) + ' mnt' : (age < 172800 ? round(age / 3600) + ' jam' : round(age / 86400) + ' hari'))) + ' lalu')"},
        {"name": "atk", "update": "toNumber(D.attack_counter) || 0"},
        {"name": "atkThr", "update": "toNumber(D.attack_threshold) || 10"},
        {"name": "rec", "update": "toNumber(D.recovery_counter) || 0"},
        {"name": "recThr", "update": "toNumber(D.recovery_threshold) || 5"},
        {"name": "ips", "update": "toNumber(D.ips_counter) || 0"},
        {"name": "ipsThr", "update": "toNumber(D.ips_threshold) || 20"},
        {"name": "held", "update": "state == 'UNDER MONITORING' && atk >= atkThr"},
        {"name": "blocked", "update": "D.block_active == 'true' || D.block_active === true"},
        {"name": "blkIP", "update": "B.src_ip && B.src_ip != 'unknown' ? B.src_ip : ''"},
        {"name": "blkSec", "update": "toNumber(B.block_duration_seconds || B.new_timeout_seconds) || 0"},
        {"name": "blkStrike", "update": "toNumber(B.offender_strike) || 0"},
        {"name": "src", "update": "(D.src_ip && D.src_ip != 'unknown' && D.src_ip != 'null') ? D.src_ip : ''"},
        {"name": "flow", "update": "toNumber(D.flow_pps) || 0"},
        {"name": "drop", "update": "toNumber(D.dropped_pps) || 0"},
        {"name": "rf", "update": "lower(D.rf_prediction || '-')"},
        {"name": "xgb", "update": "lower(D.xgb_prediction || '-')"},
        {"name": "lab", "update": "(D.label && D.label != 'null' && D.label != 'None') ? D.label : '-'"},
        # jendela strip: menit terakhir rentang dashboard, maks 60 menit
        {"name": "endM", "update": "floor((tfMax != null ? tfMax : (L ? +L.t : tick)) / 60000) * 60000"},
        {"name": "nStrip", "update": "(tfMin != null && tfMax != null) ? clamp(floor((tfMax - tfMin) / 60000), 1, %d) : %d" % (STRIP_MAX, STRIP_MAX)},
        {"name": "nMl", "update": "min(%d, nStrip)" % ML_N},
        {"name": "winTxt", "update": "nStrip + ' mnt'"},
        {"name": "SS", "update": "length(data('stripSum')) ? data('stripSum')[0] : {d: 0, b: 0, f: 0}"},
        {"name": "mlMax", "update": "max(1, extent(pluck(data('mlb'), 'ml'))[1] || 1)"},
        {"name": "gap", "value": 10},
        {"name": "H", "update": "height"},
        # lebar kartu: status 25 %, link 21 %, tiga kartu tengah sama besar
        {"name": "w0", "update": "floor((width - 4 * gap) * 0.25)"},
        {"name": "w4", "update": "floor((width - 4 * gap) * 0.21)"},
        {"name": "wm", "update": "(width - 4 * gap - w0 - w4) / 3"},
        {"name": "x1", "update": "w0 + gap"}, {"name": "x2", "update": "x1 + wm + gap"},
        {"name": "x3", "update": "x2 + wm + gap"}, {"name": "x4", "update": "x3 + wm + gap"},
        {"name": "iw0", "update": "w0 - 28"}, {"name": "iwm", "update": "wm - 28"}, {"name": "iw4", "update": "w4 - 28"},
        {"name": "lw2", "update": "(iw4 - 14) / 2"},
        {"name": "miniH", "update": "max(52, (H - 38 - 24) / 2)"},
        {"name": "spH", "update": "clamp(miniH - 46, 12, 28)"},
        # teks status: muat di lebar kartu, maks 40 px (Inter Bold kapital ~0.72 em per huruf)
        {"name": "big", "update": "max(16, min(length(stLines) > 1 ? 29 : 42, (iw0 - 24) / (0.74 * stMax)))"},
        {"name": "by0", "update": "40 + big * 0.84"},
        {"name": "descY", "update": "by0 + (length(stLines) - 1) * big * 1.06 + 22"},
        {"name": "ringR", "update": "clamp(min(wm * 0.19, (H - 96) / 2), 26, 52)"},
        {"name": "ringCx", "update": "14 + ringR"}, {"name": "ringCy", "update": "40 + ringR + 6"},
        {"name": "atkFrac", "update": "clamp(atk / max(1, atkThr), 0, 1)"},
        {"name": "atkCol", "update": "held ? '%s' : (atk >= atkThr ? '%s' : (atk > 0 ? '%s' : '%s'))" % (WARN, CRIT, SERI, INK3)},
    ]

    def card(i, x, w, title, marks):
        return {"type": "group", "name": "card%d" % i, "encode": {"update": {
            "x": {"signal": x}, "y": v(0), "width": {"signal": w}, "height": {"signal": "H"},
            "fill": v(CARD), "stroke": v(LINE), "strokeWidth": v(1), "cornerRadius": v(8)}},
            "marks": [T(14, 22, "'%s'" % title, 10.5, INK2, 600, limit="=%s - 28" % w, name="cardtitle")] + marks}

    def segbar(data, x0, y, total, n, filled, color, h=6, gap=2):
        seg = "max(1, (%s - (%s - 1) * %d) / %s)" % (total, n, gap, n)
        return {"type": "rect", "from": {"data": data}, "encode": {"update": {
            "x": {"signal": "%s + datum.data * (%s + %d)" % (x0, seg, gap)}, "y": v(y),
            "width": {"signal": seg}, "height": v(h), "cornerRadius": v(2),
            "fill": {"signal": "datum.data < (%s) ? (%s) : '%s'" % (filled, color, OFF)}}}}

    # --- 0: status IDS + strip per menit
    cell = "max(1, (iw0 - (nStrip - 1) * 2) / max(1, nStrip))"
    c0 = card(0, "0", "w0", "STATUS IDS", [
        dot("=w0 - 14 - %s - 9" % mono_w("length(freshTxt)", 10.5), 18.5, "=freshCol", 30),
        T("=w0 - 14", 22, "freshTxt", 10.5, INK2, 400, align="right", font=MONO, name="fresh"),
        dot(22, "=by0 - big * 0.36", "=stCol", "=max(64, big * 3.4)"),
        T(36, "=by0", "stLines", "=big", "=stCol", 700, name="state_text", line_h="=big * 1.06"),
        T(14, "=descY", "stDesc + (src && state != 'NORMAL' ? ' · ' + src : '')", 12.5, INK2, 400, limit="=iw0", name="st_desc"),
        T(14, "=descY + 17", "'label uji: ' + lab + ((D.scenario && D.scenario != 'null' && D.scenario != 'None') ? ' · ' + D.scenario : '')",
          10.5, INK3, 400, font=MONO, limit="=iw0"),
        T(14, "=H - 64", "upper(winTxt) + ' TERAKHIR'", 10, INK3, 600, limit="=iw0 * 0.5"),
        T("=w0 - 14", "=H - 64", "SS.d + ' DoS · ' + SS.b + ' diblokir'", 10.5, INK2, 400, align="right", font=MONO,
          limit="=iw0 * 0.5"),
        {"type": "rect", "from": {"data": "cells"}, "encode": {"update": {
            "x": {"signal": "14 + datum.i * (%s + 2)" % cell}, "width": {"signal": cell},
            "y": {"signal": "H - 55"}, "height": v(30), "cornerRadius": v(3),
            "fill": {"signal": "datum.k == 'dos' ? '%s' : (datum.k == 'blk' ? '%s' : (datum.k == 'rec' ? '%s' : (datum.k == 'ok' ? '%s' : '%s')))" % (
                CRIT, BLOCK, INFO, GOOD, OFF)},
            "opacity": {"signal": "datum.k == 'ok' ? 0.8 : 1"}, "tooltip": {"field": "tip"}}}},
        {"type": "symbol", "from": {"data": "legend"}, "encode": {"update": {
            "x": {"field": "off", "offset": 17}, "y": {"signal": "H - 13"}, "size": v(28), "fill": {"field": "c"}}}},
        {"type": "text", "from": {"data": "legend"}, "encode": {"update": {
            "x": {"field": "off", "offset": 24}, "y": {"signal": "H - 9.5"}, "text": {"field": "t"}, "fill": v(INK2),
            "fontSize": v(10), "font": v(SANS)}}},
    ])

    # --- 1: counter stateful (cincin)
    def arc(r0, r1, a1, col):
        return {"type": "arc", "encode": {"update": {
            "x": {"signal": "ringCx"}, "y": {"signal": "ringCy"}, "innerRadius": {"signal": r0}, "outerRadius": {"signal": r1},
            "startAngle": v(-2.356), "endAngle": {"signal": a1}, "cornerRadius": v(3), "fill": col}}}
    c1 = card(1, "x1", "wm", "COUNTER STATEFUL", [
        arc("ringR - 8", "ringR", "2.356", v(OFF)),
        arc("ringR - 8", "ringR", "-2.356 + 4.712 * atkFrac", {"signal": "atkCol"}),
        T("=ringCx", "=ringCy + 7", "atk + ''", "=min(30, ringR * 0.72)", "=atk > 0 ? atkCol : '%s'" % INK, 600, align="center",
          font=MONO, name="atk_num"),
        T("=ringCx", "=ringCy + ringR * 0.62", "'dari ' + atkThr", 10, INK3, 400, align="center", font=MONO),
        T("=ringCx * 2 + 12", "=ringCy - 14", "held ? ['ditahan:', 'ML capai', 'ambang, tak', 'ada trafik'] : ['sampel DoS', 'beruntun', 'konfirmasi', 'di ' + atkThr]",
          11.5, "=held ? '%s' : '%s'" % (WARN, INK2), 400, line_h=15, limit="=wm - ringCx * 2 - 26", name="atk_desc"),
        T(14, "=H - 26", "'pulih ' + rec + '/' + recThr", 10.5, INK2, 400, font=MONO, name="rec_txt"),
        T("=wm - 14", "=H - 26", "C ? 'DoS akhir ' + timeFormat(C.t, '%H:%M') : 'belum ada DoS'", 10.5, INK3, 400, align="right",
          font=MONO, limit="=iwm * 0.58"),
        segbar("segR", "14", "=H - 18", "iwm", "recThr", "rec", "'%s'" % GOOD, h=6),
    ])

    # --- 2: IPS nftables
    def row(k, txt, val, col="'%s'" % INK):
        return [T(14, "=H - %d" % k, txt, 11, INK2, 400, font=MONO, limit="=iwm * 0.62"),
                T("=wm - 14", "=H - %d" % k, val, 11, "=" + col, 500, align="right", font=MONO)]
    blk_line = ("blocked && blkIP ? (iwm >= 190 ? 'IP ' : '') + blkIP + (blkSec > 0 ? ' · ' + %s : '') + (blkStrike > 0 ? ' · ke-' + blkStrike : '') "
                ": 'akhir: ' + (B.event_name || D.ips_action || 'IDLE')") % dur("blkSec")
    c2 = card(2, "x2", "wm", "IPS · NFTABLES", [
        T(14, 62, "blocked ? 'BLOCKING' : 'CLEAR'", "=min(30, iwm / 5.4)", "=blocked ? '%s' : '%s'" % (BLOCK_HI, GOOD), 700, name="ips_state"),
        T(14, 82, blk_line, 11, "=blocked && blkStrike > 1 ? '%s' : '%s'" % (SERI, INK2), 400, font=MONO, limit="=iwm"),
        T(14, 104, "'counter IPS'", 10.5, INK3, 400, font=MONO),
        T("=wm - 14", 104, "ips + '/' + ipsThr", 10.5, INK2, 400, font=MONO, align="right"),
        segbar("segI", "14", 111, "iwm", "ipsThr", "ips", "ips >= ipsThr ? '%s' : '%s'" % (CRIT, BLOCK), h=6, gap=1),
    ] + row(64, "'masuk'", "format(flow, ',.1f') + ' pps'", "flow > 0 ? '%s' : '%s'" % (DATA, INK))
      + row(47, "'dibuang'", "format(drop, ',.1f') + ' pps'", "drop > 0 ? '%s' : '%s'" % (DATA, INK))
      + row(30, "'blokir ' + winTxt", "SS.b + ''")
      + row(13, "'blokir gagal'", "SS.f + ''", "SS.f > 0 ? '%s' : '%s'" % (CRIT, INK)))

    # --- 3: ensemble ML
    def model_row(y, name, short, val):
        col = "%s == 'dos' ? '%s' : (%s == 'normal' ? '%s' : '%s')" % (val, CRIT, val, GOOD, MUTE)
        return [
            T(14, y, "wm >= 175 ? '%s' : '%s'" % (name, short), 12.5, INK, 400),
            dot("=wm - 14 - %s - 9" % mono_w("length(upper(%s))" % val, 11), y - 4, "=" + col, 34),
            T("=wm - 14", y, "upper(%s)" % val, 11, "=" + col, 600, font=MONO, align="right"),
        ]
    bw = "max(1, (iwm - (nMl - 1) * 3) / max(1, nMl))"
    c3 = card(3, "x3", "wm", "ENSEMBLE ML", model_row(52, "Random Forest", "RF", "rf") + model_row(75, "XGBoost", "XGB", "xgb") + [
        hline(14, "=wm - 14", 88, LINE),
        T(14, 105, "rf == xgb ? 'sepakat: ' : 'model berbeda pendapat'", 11, INK3, 400, font=MONO, limit="=iwm"),
        T("=16 + %s" % mono_w("9", 11), 105, "rf == xgb ? upper(rf) : ''", 11,
          "=rf == 'dos' ? '%s' : (rf == 'normal' ? '%s' : '%s')" % (CRIT, GOOD, MUTE), 600, font=MONO),
        T(14, "=H - 68", "iwm >= 200 ? 'sampel RF∧XGB = DoS / menit' : 'RF∧XGB = DoS / menit'", 10.5, INK3, 400, limit="=iwm - 46"),
        T("=wm - 14", "=H - 68", "nMl + ' mnt'", 10.5, INK3, 400, align="right", font=MONO),
        R(14, "=H - 13", "=iwm", 1, LINE),
        {"type": "rect", "from": {"data": "mlb"}, "encode": {"update": {
            "x": {"signal": "14 + datum.j * (%s + 3)" % bw}, "width": {"signal": bw},
            "y": {"signal": "H - 14 - max(2, 42 * datum.ml / mlMax)"}, "y2": {"signal": "H - 14"}, "cornerRadius": v(2),
            "fill": {"signal": "datum.ml > 0 ? '%s' : '%s'" % (WARN, LINE)},
            "tooltip": {"signal": "{'Menit': timeFormat(datum.mk, '%H:%M'), 'Sampel RF∧XGB = DoS': datum.ml, 'Sampel telemetri': datum.n}"}}}},
    ])

    # --- 4: link ESP32 -> Pi (4 angka + sparkline 5 menit terakhir)
    c4 = card(4, "x4", "w4", "LINK ESP32 → PI", [
        {"type": "text", "from": {"data": "mini"}, "encode": {"update": {
            "x": {"field": "cx"}, "y": {"signal": "datum.cy + 12"}, "text": {"field": "cap"}, "fill": v(INK3),
            "fontSize": v(9.5), "fontWeight": v(600), "font": v(SANS)}}},
        {"type": "text", "from": {"data": "mini"}, "encode": {"update": {
            "x": {"field": "cx"}, "y": {"signal": "datum.cy + 31"}, "text": {"field": "val"}, "fill": v(INK),
            "fontSize": v(17), "fontWeight": v(500), "font": v(MONO)}}},
        {"type": "text", "from": {"data": "mini"}, "encode": {"update": {
            "x": {"signal": "datum.cx + %s + 4" % mono_w("length(datum.val)", 17)}, "y": {"signal": "datum.cy + 31"},
            "text": {"field": "unit"}, "fill": v(INK3), "fontSize": v(10), "font": v(MONO)}}},
        {"type": "group", "name": "spk", "from": {"facet": {"name": "sp", "data": "sparkF", "groupby": ["idx"]}},
         "encode": {"update": {
             "x": {"signal": "14 + (datum.idx % 2) * (lw2 + 14)"}, "y": {"signal": "38 + floor(datum.idx / 2) * miniH + 38"},
             "width": {"signal": "lw2"}, "height": {"signal": "spH"}}},
         "scales": [{"name": "sx", "type": "time", "domain": {"data": "sp", "field": "t"}, "range": [0, {"signal": "lw2"}]},
                    {"name": "sy", "type": "linear", "domain": {"data": "sp", "field": "value"}, "range": [{"signal": "spH"}, 0],
                     "zero": True, "nice": False}],
         "marks": [{"type": "area", "from": {"data": "sp"}, "encode": {"update": {
             "x": {"scale": "sx", "field": "t"}, "y": {"scale": "sy", "field": "value"}, "y2": {"scale": "sy", "value": 0},
             "fill": v(ACC), "fillOpacity": v(0.13)}}},
                   {"type": "line", "from": {"data": "sp"}, "encode": {"update": {
                       "x": {"scale": "sx", "field": "t"}, "y": {"scale": "sy", "field": "value"}, "stroke": v(ACC),
                       "strokeWidth": v(1.2)}}}]},
        T(14, "=H - 11", "'net ' + format(toNumber(D.network_health) || 0, '.0f') + '% · http ' + format(toNumber(D.http_success_rate) || 0, '.0f') + '% · CPU ' + (iw4 >= 225 ? 'ESP32 ' : '') + format(toNumber(D.esp32_cpu_load) || 0, '.0f') + '%'",
          10.5, INK3, 400, font=MONO, limit="=iw4"),
    ])
    s["marks"] = [c0, c1, c2, c3, c4]
    return s


# ======================================================================
# 2) Telemetri · Kokpit (4 kartu grafik 2×2, pita DoS/pemulihan, kursor sinkron)
# ======================================================================
METRICS = [  # key, nama kartu, satuan, format, field
    ("pps", "Packet rate", "pps", ",.1f", "packet_rate_pps"),
    ("rtt", "RTT", "ms", ",.0f", "rtt_ms"),
    ("interval", "Interval kirim", "ms", ",.0f", "interval_ms"),
    ("jitter", "Jitter", "ms", ",.0f", "jitter_ms"),
]


def spec_telemetry():
    s = base("GARDA-IoT · telemetri ESP32 → Raspberry Pi (near real-time)")
    keys = [m[0] for m in METRICS]
    fmt = arr([m[3] for m in METRICS])
    s["signals"] = TF_SIGNALS + [
        {"name": "headerH", "value": 42}, {"name": "gap", "value": 10},
        {"name": "cw", "update": "(width - gap) / 2"},
        {"name": "ch", "update": "max(120, (height - headerH - gap) / 2)"},
        {"name": "gl", "value": 40},                      # kolom label sumbu-y di dalam kartu
        {"name": "px0", "update": "14 + gl"},             # awal area plot (koordinat kartu)
        {"name": "plotW", "update": "max(60, cw - px0 - 16)"},
        {"name": "py0", "value": 56},
        {"name": "plotH", "update": "max(40, ch - py0 - 26)"},
        # kursor: posisi mouse -> waktu, di kartu mana pun (kursor sinkron 4 grafik)
        {"name": "hover", "value": None, "on": [
            {"events": "mousemove", "update":
             "(y() >= headerH && ((x() % (cw + gap)) - px0) >= 0 && ((x() % (cw + gap)) - px0) <= plotW) ? "
             "invert('x', (x() % (cw + gap)) - px0) : null"},
            {"events": "mouseout", "update": "null"}]},
        {"name": "n", "update": "length(data('raw'))"},
        {"name": "span", "update": "n > 1 ? (data('raw')[n - 1].t - data('raw')[0].t) / 1000 : 0"},
        {"name": "rate", "update": "span > 0 ? (n - 1) / span : 0"},
        {"name": "p50", "update": "length(data('lagq')) > 0 ? data('lagq')[0].value : null"},
        {"name": "p95", "update": "length(data('lagq')) > 1 ? data('lagq')[1].value : null"},
        {"name": "p50s", "update": "p50 != null ? format(p50, '.1f') : '–'"},
        {"name": "p95s", "update": "p95 != null ? format(p95, '.1f') : '–'"},
        {"name": "subFull", "update": "n + (n >= 5000 ? '+ (dibatasi)' : '') + ' sampel (' + format(rate, '.1f') + '/s) · latensi Pi→Wazuh p50 ' + p50s + ' s, p95 ' + p95s + ' s · auto-refresh 5 s'"},
        {"name": "subShort", "update": "n + ' sampel · latensi p50 ' + p50s + ' s / p95 ' + p95s + ' s'"},
        {"name": "xMin", "update": "tfMin != null ? tfMin : (n ? data('raw')[0].t : now() - 900000)"},
        {"name": "xMax", "update": "tfMax != null ? tfMax : (n ? data('raw')[n - 1].t : now())"},
        {"name": "spanMs", "update": "xMax - xMin"},
        {"name": "spanTxt", "update": "spanMs < 5400000 ? round(spanMs / 60000) + ' mnt' : (spanMs < 172800000 ? format(spanMs / 3600000, '.0f') + ' jam' : format(spanMs / 86400000, '.0f') + ' hari')"},
    ]
    s["data"] = [
        tf_bounds(),
        dict(name="raw", **es({
            "size": 5000, "query": {"bool": {"must": [{"term": {"rule.id": "100151"}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.timestamp", "data.final_state", "data.block_active", "data.interval_ms", "data.rtt_ms",
                        "data.jitter_ms", "data.packet_rate_pps"]}),
            transform=[
                {"type": "formula", "as": "t", "expr": "toDate(datum._source.data.timestamp || datum._source.timestamp)"},
                {"type": "formula", "as": "lag", "expr": "(toDate(datum._source.timestamp) - datum.t) / 1000"},
                {"type": "formula", "as": "state", "expr": "datum._source.data.final_state || 'UNKNOWN'"},
            ] + [{"type": "formula", "as": k, "expr": "toNumber(datum._source.data.%s)" % f} for k, _, _, _, f in METRICS] + [
                {"type": "collect", "sort": {"field": "t"}},
                {"type": "window", "ops": ["lead"], "fields": ["t"], "as": ["tn"]},
                {"type": "formula", "as": "t2", "expr": "isValid(datum.tn) && datum.tn - datum.t < 10000 ? datum.tn : datum.t"},
            ]),
        {"name": "lagq", "source": "raw", "transform": [
            {"type": "filter", "expr": "isValid(datum.lag) && datum.lag > -30 && datum.lag < 600"},
            {"type": "quantile", "field": "lag", "probs": [0.5, 0.95], "as": ["prob", "value"]}]},
        {"name": "bands", "source": "raw", "transform": [
            {"type": "filter", "expr": "indexof(['CONFIRMED DOS ATTACK', 'DOS ATTACK IN PROGRESS', 'RECOVERY MONITORING'], datum.state) >= 0"}]},
        {"name": "folded", "source": "raw", "transform": [
            {"type": "fold", "fields": keys, "as": ["key", "value"]},
            {"type": "filter", "expr": "isValid(datum.value) && isFinite(datum.value)"},
            {"type": "formula", "as": "idx", "expr": "indexof(%s, datum.key)" % arr(keys)},
            {"type": "window", "groupby": ["idx"], "sort": {"field": "t"}, "ops": ["mean"], "fields": ["value"],
             "as": ["ma"], "frame": [-9, 0]}]},
        {"name": "stat", "source": "folded", "transform": [
            {"type": "aggregate", "groupby": ["idx"], "ops": ["max", "median", "count"], "fields": ["value", "value", "value"],
             "as": ["vmax", "vmed", "cnt"]}]},
        {"name": "last", "source": "folded", "transform": [
            {"type": "window", "sort": {"field": "t", "order": "descending"}, "groupby": ["idx"],
             "ops": ["row_number"], "as": ["rn"]},
            {"type": "filter", "expr": "datum.rn == 1"}]},
        {"name": "cards", "values": [{"idx": i, "name": nm, "unit": u, "fmt": fm} for i, (k, nm, u, fm, f) in enumerate(METRICS)],
         "transform": [
             {"type": "lookup", "from": "stat", "key": "idx", "fields": ["idx"], "values": ["vmax", "vmed", "cnt"]},
             {"type": "lookup", "from": "last", "key": "idx", "fields": ["idx"], "values": ["value"], "as": ["now"]},
             {"type": "formula", "as": "cx", "expr": "(datum.idx % 2) * (cw + gap)"},
             {"type": "formula", "as": "cy", "expr": "headerH + floor(datum.idx / 2) * (ch + gap)"},
             {"type": "formula", "as": "val", "expr": "isValid(datum.now) ? format(datum.now, datum.fmt) : '–'"},
             {"type": "formula", "as": "uw", "expr": mono_w("length(datum.unit)", 11)},
             {"type": "formula", "as": "note", "expr": "isValid(datum.vmax) ? 'maks ' + format(datum.vmax, datum.fmt) + ' · median ' + format(datum.vmed, datum.fmt) + ' ' + datum.unit + ' · ' + spanTxt : 'belum ada sampel'"}]},
        {"name": "hoverpts", "source": "folded", "transform": [
            {"type": "filter", "expr": "hover != null"},
            {"type": "formula", "as": "dist", "expr": "abs(datum.t - hover)"},
            {"type": "window", "sort": {"field": "dist"}, "groupby": ["idx"], "ops": ["row_number"], "as": ["rn"]},
            {"type": "filter", "expr": "datum.rn == 1"},
            {"type": "formula", "as": "lab", "expr": "format(datum.value, %s[datum.idx]) + ' %s ' + timeFormat(datum.t, '%%H:%%M:%%S')" % (fmt, "·")},
            {"type": "formula", "as": "lw", "expr": mono_w("length(datum.lab)", 10) + " + 12"}]},
        {"name": "legend", "values": [
            {"t": "DoS aktif", "k": "band", "c": CRIT, "o": 0.4}, {"t": "pemulihan", "k": "band", "c": INFO, "o": 0.35},
            {"t": "rata-rata 10 sampel", "k": "ma", "c": ACC, "o": 1}, {"t": "mentah", "k": "raw", "c": ACC, "o": 0.45}],
         "transform": [
             {"type": "window", "ops": ["row_number"], "as": ["i"]},
             {"type": "formula", "as": "w", "expr": mono_w("length(datum.t)", 10) + " + 30"},
             {"type": "window", "sort": {"field": "i"}, "ops": ["sum"], "fields": ["w"], "as": ["cum"], "frame": [None, 0]},
             {"type": "formula", "as": "off", "expr": "datum.cum - datum.w"}]},
    ]
    s["scales"] = [{"name": "x", "type": "time", "domain": {"signal": "[xMin, xMax]"}, "range": [0, {"signal": "plotW"}]}]
    leg_total = "length(data('legend')) ? data('legend')[length(data('legend')) - 1].cum : 0"
    tfmt = "(xMax - xMin) < 180000 ? '%H:%M:%S' : ((xMax - xMin) < 129600000 ? '%H:%M' : '%d %b %H:%M')"
    plot_marks = [
        {"type": "rect", "from": {"data": "bands"}, "encode": {"update": {
            "x": {"scale": "x", "field": "t"}, "x2": {"scale": "x", "field": "t2"}, "y": v(0), "y2": {"signal": "plotH"},
            "fill": {"signal": "datum.state == 'RECOVERY MONITORING' ? '%s' : '%s'" % (INFO, CRIT)},
            "opacity": {"signal": "datum.state == 'RECOVERY MONITORING' ? 0.16 : 0.24"}}}},
        {"type": "area", "from": {"data": "series"}, "encode": {"update": {
            "x": {"scale": "x", "field": "t"}, "y": {"scale": "y", "field": "ma"}, "y2": {"scale": "y", "value": 0},
            "interpolate": v("monotone"), "fill": v(ACC), "fillOpacity": v(0.10)}}},
        {"type": "line", "from": {"data": "series"}, "encode": {"update": {
            "x": {"scale": "x", "field": "t"}, "y": {"scale": "y", "field": "value"},
            "stroke": v(ACC), "strokeWidth": v(0.8), "strokeOpacity": v(0.38)}}},
        {"type": "line", "from": {"data": "series"}, "encode": {"update": {
            "x": {"scale": "x", "field": "t"}, "y": {"scale": "y", "field": "ma"}, "interpolate": v("monotone"),
            "stroke": v(ACC), "strokeWidth": v(1.7)}}},
        # kursor + nilai di setiap kartu
        {"type": "rule", "encode": {"update": {
            "x": {"signal": "hover != null ? scale('x', hover) : -99"}, "y": v(0), "y2": {"signal": "plotH"},
            "stroke": v(INK), "strokeOpacity": v(0.45), "strokeWidth": v(1)}}},
        {"type": "symbol", "from": {"data": "hoverpts"}, "encode": {"update": {
            "x": {"scale": "x", "field": "t"}, "y": {"scale": "y", "field": "value"}, "size": v(44),
            "fill": v(ACC), "stroke": v(CARD), "strokeWidth": v(2),
            "opacity": {"signal": "datum.idx == parent.idx ? 1 : 0"}}}},
        {"type": "rect", "from": {"data": "hoverpts"}, "encode": {"update": {
            "x": {"signal": "scale('x', datum.t) + (scale('x', datum.t) + datum.lw + 10 > plotW ? -datum.lw - 8 : 8)"},
            "y": {"signal": "clamp(scale('y', datum.value) - 22, 2, plotH - 20)"}, "width": {"field": "lw"}, "height": v(18),
            "fill": v(BG), "stroke": v(LINE), "strokeWidth": v(1), "cornerRadius": v(3),
            "opacity": {"signal": "datum.idx == parent.idx ? 0.96 : 0"}}}},
        {"type": "text", "from": {"data": "hoverpts"}, "encode": {"update": {
            "x": {"signal": "scale('x', datum.t) + (scale('x', datum.t) + datum.lw + 10 > plotW ? -datum.lw - 2 : 14)"},
            "y": {"signal": "clamp(scale('y', datum.value) - 22, 2, plotH - 20) + 13"},
            "text": {"field": "lab"}, "fill": v(INK), "fontSize": v(10), "font": v(MONO),
            "opacity": {"signal": "datum.idx == parent.idx ? 1 : 0"}}}},
    ]
    s["marks"] = [
        T(0, 14, "'TELEMETRI ESP32 → RASPBERRY PI'", 13, INK, 700, name="title"),
        T(0, 32, "length(subFull) * 6 <= width - (%s) - 16 ? subFull : subShort" % leg_total, 10.5, INK3, 400, font=MONO,
          limit="=width - (%s) - 16" % leg_total, name="subtitle"),
        {"type": "group", "encode": {"update": {"x": {"signal": "width - (%s)" % leg_total}, "y": v(23)}},
         "marks": [
             {"type": "rect", "from": {"data": "legend"}, "encode": {"update": {
                 "x": {"field": "off"}, "y": v(0), "width": v(16), "height": v(10), "fill": {"field": "c"},
                 "opacity": {"signal": "datum.k == 'band' ? datum.o : 0"}}}},
             {"type": "rule", "from": {"data": "legend"}, "encode": {"update": {
                 "x": {"field": "off"}, "x2": {"field": "off", "offset": 16}, "y": v(5), "stroke": {"field": "c"},
                 "strokeWidth": {"signal": "datum.k == 'ma' ? 1.7 : 0.8"},
                 "opacity": {"signal": "datum.k == 'band' ? 0 : datum.o"}}}},
             {"type": "text", "from": {"data": "legend"}, "encode": {"update": {
                 "x": {"field": "off", "offset": 22}, "y": v(9), "text": {"field": "t"}, "fill": v(INK2),
                 "fontSize": v(10), "font": v(MONO)}}}]},
        # latar kartu + judul + nilai sekarang
        {"type": "rect", "name": "cardbg", "from": {"data": "cards"}, "encode": {"update": {
            "x": {"field": "cx"}, "y": {"field": "cy"}, "width": {"signal": "cw"}, "height": {"signal": "ch"},
            "fill": v(CARD), "stroke": v(LINE), "strokeWidth": v(1), "cornerRadius": v(8)}}},
        {"type": "text", "from": {"data": "cards"}, "encode": {"update": {
            "x": {"field": "cx", "offset": 14}, "y": {"field": "cy", "offset": 23}, "text": {"field": "name"},
            "fill": v(INK), "fontSize": v(12.5), "fontWeight": v(600), "font": v(SANS)}}},
        {"type": "text", "from": {"data": "cards"}, "encode": {"update": {
            "x": {"signal": "datum.cx + 14 + length(datum.name) * 6.5 + 7"}, "y": {"field": "cy", "offset": 23},
            "text": {"field": "unit"}, "fill": v(INK3), "fontSize": v(11), "font": v(MONO)}}},
        {"type": "text", "from": {"data": "cards"}, "encode": {"update": {
            "x": {"field": "cx", "offset": 14}, "y": {"field": "cy", "offset": 40}, "text": {"field": "note"},
            "fill": v(INK3), "fontSize": v(10.5), "font": v(MONO),
            "limit": {"signal": "cw - 28 - %s - 30" % mono_w("8", 22)}}}},
        {"type": "text", "from": {"data": "cards"}, "encode": {"update": {
            "x": {"signal": "datum.cx + cw - 14 - datum.uw - 4"}, "y": {"field": "cy", "offset": 37}, "align": v("right"),
            "text": {"field": "val"}, "fill": v(INK), "fontSize": v(22), "fontWeight": v(500), "font": v(MONO)}}},
        {"type": "text", "from": {"data": "cards"}, "encode": {"update": {
            "x": {"signal": "datum.cx + cw - 14"}, "y": {"field": "cy", "offset": 37}, "align": v("right"),
            "text": {"field": "unit"}, "fill": v(INK3), "fontSize": v(11), "font": v(MONO)}}},
        # area plot per metrik (facet)
        {"type": "group", "name": "plot",
         "from": {"facet": {"name": "series", "data": "folded", "groupby": ["idx"]}},
         "encode": {"update": {
             "x": {"signal": "(datum.idx % 2) * (cw + gap) + px0"},
             "y": {"signal": "headerH + floor(datum.idx / 2) * (ch + gap) + py0"},
             "width": {"signal": "plotW"}, "height": {"signal": "plotH"}}},
         "scales": [{"name": "y", "type": "linear", "domain": {"data": "series", "field": "value"},
                     "range": [{"signal": "plotH"}, 0], "nice": True, "zero": True}],
         "axes": [{"orient": "left", "scale": "y", "tickCount": 3, "grid": True, "gridColor": GRIDS, "gridWidth": 1,
                   "domain": False, "ticks": False, "labelColor": INK3, "labelFontSize": 10, "labelPadding": 8,
                   "labelFont": MONO, "encode": {"labels": {"update": {"text": {"signal": YLAB}}}}},
                  {"orient": "bottom", "scale": "x", "labelColor": INK3, "labelFontSize": 10, "labelFont": MONO,
                   "domainColor": LINE, "tickColor": LINE, "tickSize": 4, "labelPadding": 4,
                   "tickCount": {"signal": "max(2, floor(plotW / 110))"}, "labelFlush": 30, "labelOverlap": True,
                   "encode": {"labels": {"update": {"text": {"signal": "timeFormat(datum.value, %s)" % tfmt}}}}}],
         "marks": plot_marks},
        T("=width / 2", "=headerH + ch / 2", "n ? '' : 'Belum ada telemetri (rule 100151) di rentang waktu ini'", 12.5, INK2, 500,
          align="center"),
    ]
    return s


# ======================================================================
# 3) Timeline insiden
# ======================================================================
LANES = ["ML ANOMALI", "IDS STATEFUL", "IPS NFTABLES", "TELEGRAM / SOC", "UJI / SISTEM"]
EVS = {  # event -> (lajur, bentuk, warna, ukuran, label)
    "DOS_CONFIRMED": (1, "triangle-up", CRIT, 110, "DoS"),
    "DOS_CONFIRM_HELD": (1, "triangle-up", WARN, 90, "DITAHAN"),
    "RECOVERY_COMPLETE": (1, "circle", GOOD, 70, "PULIH"),
    "CASE_INTERRUPTED_BY_RESTART": (1, "cross", WARN, 70, "RESTART"),
    "AUTO_BLOCK": (2, "square", BLOCK, 90, "BLOCK"),
    "AUTO_BLOCK_FAILED": (2, "cross", CRIT, 90, "BLOCK GAGAL"),
    "BLOCK_EXTENDED": (2, "diamond", BLOCK_HI, 50, ""),
    "BLOCK_EXPIRED": (2, "circle", INK2, 60, "UNBLOCK"),
    "UNBLOCK_APPLIED": (2, "circle", GOOD, 70, "UNBLOCK MANUAL"),
    "OFFENDER_RESET": (2, "circle", GOOD, 60, "RESET"),
    "BLOCK_NO_LONGER_ACTIVE": (2, "circle", MUTE, 50, ""),
    "TELEGRAM_ALERT_SENT": (3, "circle", INFO, 70, "ALERT"),
    "TELEGRAM_FOLLOWUP_SENT": (3, "circle", INK3, 30, ""),
    "TELEGRAM_ALERT_DEFERRED": (3, "circle", WARN, 60, "TUNDA"),
    "TELEGRAM_ALERT_FAILED": (3, "cross", CRIT, 80, "TG GAGAL"),
    "IGNORE_REQUEST": (3, "diamond", WARN, 60, ""),
    "IGNORE_APPLIED": (3, "diamond", WARN, 90, "IGNORE"),
    "IGNORE_FAILED": (3, "cross", CRIT, 80, "IGNORE GAGAL"),
    "EXPIRED_NO_ACTION": (3, "square", INK3, 40, ""),
    "TELEGRAM_POLL_ERROR": (4, "cross", WARN, 60, "TG ERROR"),
    "TELEGRAM_CONTROLLER_STARTED": (4, "circle", INK3, 40, "TG AKTIF"),
    "LABEL_CHANGED": (4, "stroke", INK2, 0, ""),
}
# Lebar 1 karakter label timeline (Roboto Mono 9.5 px)
CW = MW * 9.5


def spec_timeline():
    s = base("GARDA-IoT · timeline insiden")
    evs = list(EVS)
    s["signals"] = [
        {"name": "tick", "init": "now()", "on": [{"events": "timer{5000}", "update": "now()"}]},
        {"name": "gutterL", "value": 112}, {"name": "headerH", "value": 40},
        {"name": "axisH", "update": "30 + 14 * max(2, legRows)"},  # sumbu waktu + baris legenda
        {"name": "plotW", "update": "max(100, width - gutterL)"},
        {"name": "laneH", "update": "max(20, (height - headerH - axisH) / %d)" % len(LANES)},
        {"name": "nA", "update": "length(data('anom'))"},
        {"name": "nC", "update": "length(data('conf'))"},
        {"name": "tfMin", "update": "length(data('tf')) && isValid(data('tf')[0].from) ? data('tf')[0].from : null"},
        {"name": "tfMax", "update": "length(data('tf')) && isValid(data('tf')[0].to) ? data('tf')[0].to : null"},
        {"name": "tmin", "update": "tfMin != null ? tfMin : (length(data('first')) ? data('first')[0].t : (length(data('ev')) ? data('ev')[0].t : tick - 900000))"},
        {"name": "tmax", "update": "tfMax != null ? tfMax : max(tick, length(data('ev')) ? data('ev')[length(data('ev')) - 1].t : 0)"},
        {"name": "legAvail", "update": "plotW"},
        {"name": "legRows", "update": "length(data('legend')) ? data('legend')[length(data('legend')) - 1].row + 1 : 1"},
    ]
    s["data"] = [
        tf_bounds(),
        dict(name="first", **es({"size": 1, "query": {"bool": {"must": [{"term": {"rule.id": "100151"}}, TF]}},
                                 "sort": [{"timestamp": {"order": "asc"}}], "_source": ["timestamp", "data.timestamp"]}),
             transform=[{"type": "formula", "as": "t", "expr": "toDate(datum._source.data.timestamp || datum._source.timestamp)"}]),
        dict(name="ev", **es({
            "size": 5000, "query": {"bool": {
                "must": [{"term": {"rule.groups": "garda_iot"}}, {"exists": {"field": "data.event_name"}}, TF],
                "must_not": [{"term": {"rule.id": "100151"}},
                             {"terms": {"data.event_name": ["STATE_TRANSITION", "ANOMALY_CLEARED"]}}]}},
            "sort": [{"timestamp": {"order": "asc"}}],
            "_source": ["timestamp", "data.timestamp", "data.event_name", "data.case_id", "data.src_ip",
                        "data.dropped_pps", "data.detail", "data.label", "data.previous_label", "data.scenario",
                        "data.escalated", "rule.description"]}),
            transform=[
                {"type": "formula", "as": "t", "expr": "toDate(datum._source.data.timestamp || datum._source.timestamp)"},
                {"type": "formula", "as": "ev", "expr": "datum._source.data.event_name"},
                {"type": "formula", "as": "case", "expr": "datum._source.data.case_id || '-'"},
                {"type": "formula", "as": "src", "expr": "datum._source.data.src_ip || '-'"},
                {"type": "formula", "as": "srcok", "expr": "datum.src != '-' && datum.src != 'unknown' && datum.src != 'None'"},
                {"type": "formula", "as": "lane", "expr": "datum.ev == 'ANOMALY_DETECTED' ? 0 : " + lookup("datum.ev", evs, [EVS[e][0] for e in evs], "4")},
                {"type": "formula", "as": "shape", "expr": lookup("datum.ev", evs, [EVS[e][1] for e in evs], "'circle'")},
                {"type": "formula", "as": "col", "expr": "(datum.ev == 'AUTO_BLOCK' && datum._source.data.escalated == 'true') ? '%s' : %s" % (
                    SERI, lookup("datum.ev", evs, [EVS[e][2] for e in evs], "'%s'" % INK3))},
                {"type": "formula", "as": "sz", "expr": lookup("datum.ev", evs, [EVS[e][3] for e in evs], "40")},
                {"type": "formula", "as": "lab0", "expr": lookup("datum.ev", evs, [EVS[e][4] for e in evs], "''")},
                {"type": "formula", "as": "lab", "expr": "(datum.ev == 'DOS_CONFIRMED' || datum.ev == 'AUTO_BLOCK') ? datum.lab0 + ' ' + (datum.srcok ? datum.src : '(sumber ?)') : datum.lab0"},
                {"type": "formula", "as": "lw", "expr": mono_w("length(datum.lab)", 9.5)},
                {"type": "formula", "as": "tip", "expr": "{'Event': datum.ev, 'Waktu': timeFormat(datum.t, '%d %b %H:%M:%S'), 'Case': datum.case, 'Sumber': datum.src, 'Keterangan': datum._source.rule ? datum._source.rule.description : ''}"},
            ]),
        {"name": "anom", "source": "ev", "transform": [{"type": "filter", "expr": "datum.ev == 'ANOMALY_DETECTED'"}]},
        {"name": "conf", "source": "ev", "transform": [{"type": "filter", "expr": "datum.ev == 'DOS_CONFIRMED'"}]},
        {"name": "pts", "source": "ev", "transform": [{"type": "filter", "expr": "datum.lane > 0 && datum.ev != 'LABEL_CHANGED'"}]},
        # Label: event yang berdekatan di lajur yang sama digabung (mis. "BLOCK 10.200.0.2 ×2")
        # supaya tidak pernah bertumpuk. Jarak dihitung dalam piksel dari rentang waktu.
        {"name": "lbl", "source": "pts", "transform": [
            {"type": "filter", "expr": "datum.lab != ''"},
            {"type": "formula", "as": "px", "expr": "(datum.t - tmin) / max(1, tmax - tmin) * plotW"},
            {"type": "formula", "as": "pos", "expr": "(datum.ev == 'RECOVERY_COMPLETE' || datum.ev == 'BLOCK_EXPIRED' || datum.lane == 4) ? 1 : 0"},
            # label dibalik ke kiri bila dekat tepi kanan (+23 px cadangan untuk akhiran " ×n")
            {"type": "formula", "as": "flip", "expr": "datum.px + datum.lw + 35 > plotW ? 1 : 0"},
            {"type": "window", "groupby": ["lane", "pos"], "sort": {"field": "t"}, "ops": ["lag", "lag", "lag"],
             "fields": ["px", "lw", "flip"], "as": ["ppx", "plw", "pflip"]},
            {"type": "formula", "as": "nc", "expr": "datum.ppx == null ? 1 : ((datum.flip && !datum.pflip) ? (datum.px - datum.ppx > datum.lw + datum.plw + 50 ? 1 : 0) : (datum.flip ? (datum.px - datum.ppx > datum.lw + 30 ? 1 : 0) : (datum.px - datum.ppx > datum.plw + 30 ? 1 : 0)))"},
            {"type": "window", "groupby": ["lane", "pos"], "sort": {"field": "t"}, "ops": ["sum"], "fields": ["nc"],
             "as": ["cl"], "frame": [None, 0]},
            {"type": "window", "groupby": ["lane", "pos", "cl"], "sort": {"field": "t"},
             "ops": ["row_number", "count", "distinct", "distinct", "max"], "fields": [None, None, "lab", "ev", "cl"], "as": ["ri", "cn", "dn", "dev", "_c"],
             "frame": [None, None]},
            {"type": "filter", "expr": "datum.ri == 1"},
            {"type": "formula", "as": "labS", "expr": "datum.cn > 1 ? (datum.dn == 1 ? datum.lab + ' ×' + datum.cn : (datum.dev == 1 ? datum.lab0 + ' ×' + datum.cn : datum.lab + ' +' + (datum.cn - 1))) : datum.lab"},
            {"type": "formula", "as": "lw2", "expr": "length(datum.labS) * %s" % CW}]},
        # Periode label uji (ground truth dari skrip serangan): LABEL_CHANGED -> dos s/d -> normal
        {"name": "truth", "source": "ev", "transform": [
            {"type": "filter", "expr": "datum.ev == 'LABEL_CHANGED'"},
            {"type": "window", "sort": {"field": "t"}, "ops": ["lead", "row_number"], "fields": ["t", None], "as": ["tn", "rn"]},
            {"type": "formula", "as": "lab", "expr": "datum._source.data.label || ''"},
            {"type": "formula", "as": "prev", "expr": "datum._source.data.previous_label || ''"},
            {"type": "formula", "as": "start", "expr": "datum.lab == 'dos' ? datum.t : ((datum.rn == 1 && datum.prev == 'dos') ? tmin : null)"},
            {"type": "formula", "as": "end", "expr": "datum.lab == 'dos' ? (isValid(datum.tn) ? datum.tn : tmax) : datum.t"},
            {"type": "filter", "expr": "isValid(datum.start)"},
            {"type": "formula", "as": "txt", "expr": "'uji DoS' + (datum._source.data.scenario && datum._source.data.scenario != 'null' ? ' · ' + datum._source.data.scenario : '')"},
            {"type": "formula", "as": "tw", "expr": "length(datum.txt) * %s" % CW},
            # teks di dalam pita bila muat; kalau tidak, di kanan pita (atau kiri bila dekat tepi kanan)
            {"type": "formula", "as": "inside", "expr": "(datum.end - datum.start) / max(1, tmax - tmin) * plotW >= datum.tw + 10"},
            {"type": "formula", "as": "flip", "expr": "(datum.end - tmin) / max(1, tmax - tmin) * plotW + datum.tw + 8 > plotW"},
            {"type": "formula", "as": "tip", "expr": "{'Periode uji': datum.txt, 'Mulai': timeFormat(datum.start, '%H:%M:%S'), 'Selesai': timeFormat(datum.end, '%H:%M:%S'), 'Durasi (s)': format((datum.end - datum.start) / 1000, '.0f')}"}]},
        # hanya periode uji terakhir yang diberi teks (yang lain cukup pita + tooltip) agar tidak bertumpuk
        {"name": "truthLab", "source": "truth", "transform": [
            {"type": "window", "sort": {"field": "start", "order": "descending"}, "ops": ["row_number"], "as": ["rl"]},
            {"type": "filter", "expr": "datum.rl == 1"}]},

        {"name": "blockspan", "source": "ev", "transform": [
            {"type": "filter", "expr": "indexof(['AUTO_BLOCK', 'BLOCK_EXPIRED', 'UNBLOCK_APPLIED', 'BLOCK_NO_LONGER_ACTIVE'], datum.ev) >= 0"},
            {"type": "formula", "as": "isEnd", "expr": "datum.ev != 'AUTO_BLOCK' ? 1 : 0"},
            {"type": "window", "groupby": ["src"], "sort": {"field": "t"}, "ops": ["sum"], "fields": ["isEnd"],
             "as": ["segIncl"], "frame": [None, 0]},
            {"type": "formula", "as": "seg", "expr": "(datum.segIncl || 0) - datum.isEnd"},
            {"type": "formula", "as": "s", "expr": "datum.ev == 'AUTO_BLOCK' ? datum.t : null"},
            {"type": "formula", "as": "e", "expr": "datum.ev != 'AUTO_BLOCK' ? datum.t : null"},
            {"type": "aggregate", "groupby": ["src", "seg"], "ops": ["min", "min", "min"], "fields": ["s", "e", "case"],
             "as": ["start", "end", "case"]},
            {"type": "filter", "expr": "isValid(datum.start) && isFinite(datum.start)"},
            {"type": "formula", "as": "end2", "expr": "(isValid(datum.end) && isFinite(datum.end) && datum.end > datum.start) ? datum.end : tmax"}]},
        {"name": "atkspan", "source": "ev", "transform": [
            {"type": "filter", "expr": "datum.ev == 'DOS_CONFIRMED' || datum.ev == 'RECOVERY_COMPLETE'"},
            {"type": "formula", "as": "s", "expr": "datum.ev == 'DOS_CONFIRMED' ? datum.t : null"},
            {"type": "formula", "as": "e", "expr": "datum.ev == 'RECOVERY_COMPLETE' ? datum.t : null"},
            {"type": "aggregate", "groupby": ["case"], "ops": ["min", "max"], "fields": ["s", "e"], "as": ["start", "end"]},
            {"type": "filter", "expr": "isValid(datum.start) && isFinite(datum.start)"},
            {"type": "formula", "as": "end2", "expr": "(isValid(datum.end) && isFinite(datum.end) && datum.end > datum.start) ? datum.end : tmax"}]},
        {"name": "lanes", "values": [{"i": i, "name": n} for i, n in enumerate(LANES)]},
        {"name": "legend", "values": [
            {"t": "anomali ML", "shape": "stroke", "c": WARN}, {"t": "DoS", "shape": "triangle-up", "c": CRIT},
            {"t": "DoS ditahan", "shape": "triangle-up", "c": WARN},
            {"t": "pulih", "shape": "circle", "c": GOOD}, {"t": "blokir", "shape": "square", "c": BLOCK},
            {"t": "blokir berulang", "shape": "square", "c": SERI},
            {"t": "diperpanjang", "shape": "diamond", "c": BLOCK_HI}, {"t": "unblock", "shape": "circle", "c": INK2},
            {"t": "telegram", "shape": "circle", "c": INFO}, {"t": "ignore", "shape": "diamond", "c": WARN},
            {"t": "gagal", "shape": "cross", "c": CRIT}, {"t": "periode uji DoS", "shape": "square", "c": CRIT, "o": 0.3}],
         "transform": [
             {"type": "window", "ops": ["row_number"], "as": ["i"]},
             {"type": "formula", "as": "w", "expr": mono_w("length(datum.t)", 9.5) + " + 26"},
             {"type": "window", "sort": {"field": "i"}, "ops": ["sum"], "fields": ["w"], "as": ["cum"], "frame": [None, 0]},
             {"type": "window", "ops": ["sum", "max"], "fields": ["w", "w"], "as": ["tot", "wmax"], "frame": [None, None]},
             # Bungkus ke baris berikutnya; lebar efektif dikurangi item terlebar agar
             # tidak ada item yang melewati tepi kanan, berapa pun jumlah barisnya.
             {"type": "formula", "as": "row", "expr": "datum.tot <= legAvail ? 0 : floor((datum.cum - 0.001) / max(1, legAvail - datum.wmax))"},
             {"type": "window", "groupby": ["row"], "sort": {"field": "i"}, "ops": ["sum", "max"], "fields": ["w", "row"], "as": ["cum2", "_r"], "frame": [None, 0]},
             {"type": "formula", "as": "off", "expr": "datum.cum2 - datum.w"}]},
    ]
    s["scales"] = [{"name": "x", "type": "time", "domain": {"signal": "[tmin, tmax]"}, "range": [0, {"signal": "plotW"}]}]
    ly = "headerH + datum.lane * laneH + laneH / 2"
    near_right = "(scale('x', datum.t) + datum.lw2 + 12 > plotW)"
    s["marks"] = [
        T(0, 14, "width >= 640 ? 'LINIMASA INSIDEN · ML → IDS → IPS → SOC' : 'LINIMASA INSIDEN'", 13, INK, 700,
          name="title", limit="=width * 0.45"),
        T("=width", 13, "width >= 640 ? nA + ' episode anomali ML → ' + nC + ' DoS terkonfirmasi' : 'anomali ' + nA + ' → DoS ' + nC",
          10.5, INK, 400, align="right", font=MONO, limit="=width * 0.53", name="hdr_right"),
        T("=width", 29, "nA > 0 ? 'filter stateful menahan ' + max(0, nA - nC) + ' episode (' + format(max(0, nA - nC) / nA, '.1%') + ')' : 'belum ada anomali di rentang ini'",
          10, INK2, 400, align="right", font=MONO, limit="=width * 0.6", name="hdr_sub"),
        {"type": "rect", "from": {"data": "lanes"}, "encode": {"update": {
            "x": {"signal": "gutterL"}, "width": {"signal": "plotW"},
            "y": {"signal": "headerH + datum.i * laneH + 2"}, "height": {"signal": "laneH - 4"},
            "fill": {"signal": "datum.i %% 2 ? '%s' : '%s'" % (CARD2, CARD)}, "stroke": v(LINE),
            "strokeWidth": v(1), "cornerRadius": v(6)}}},
        {"type": "text", "from": {"data": "lanes"}, "encode": {"update": {
            "x": v(0), "y": {"signal": "headerH + datum.i * laneH + laneH / 2 + 4"}, "text": {"field": "name"},
            "fill": v(INK2), "fontSize": v(10), "font": v(MONO), "fontWeight": v(500)}}},
        {"type": "rect", "from": {"data": "atkspan"}, "encode": {"update": {
            "x": {"signal": "gutterL + scale('x', datum.start)"}, "x2": {"signal": "gutterL + max(scale('x', datum.end2), scale('x', datum.start) + 3)"},
            "y": {"signal": "headerH + laneH + laneH * 0.25"}, "y2": {"signal": "headerH + laneH + laneH * 0.75"},
            "fill": v(CRIT), "fillOpacity": v(0.18), "cornerRadius": v(2)}}},
        {"type": "rect", "from": {"data": "blockspan"}, "encode": {"update": {
            "x": {"signal": "gutterL + scale('x', datum.start)"}, "x2": {"signal": "gutterL + max(scale('x', datum.end2), scale('x', datum.start) + 3)"},
            "y": {"signal": "headerH + 2 * laneH + laneH * 0.25"}, "y2": {"signal": "headerH + 2 * laneH + laneH * 0.75"},
            "fill": v(BLOCK), "fillOpacity": v(0.22), "cornerRadius": v(2),
            "tooltip": {"signal": "{'Blokir IP': datum.src, 'Mulai': timeFormat(datum.start, '%H:%M:%S'), 'Durasi (s)': format((datum.end2 - datum.start) / 1000, '.0f')}"}}}},
        # periode label uji (lajur UJI / SISTEM)
        {"type": "rect", "from": {"data": "truth"}, "encode": {"update": {
            "x": {"signal": "gutterL + scale('x', datum.start)"}, "x2": {"signal": "gutterL + max(scale('x', datum.end), scale('x', datum.start) + 2)"},
            "y": {"signal": "headerH + 4 * laneH + 6"}, "y2": {"signal": "headerH + 4 * laneH + laneH * 0.42"},
            "fill": v(CRIT), "fillOpacity": v(0.12), "stroke": v(CRIT), "strokeOpacity": v(0.55), "strokeWidth": v(1),
            "cornerRadius": v(2), "tooltip": {"field": "tip"}}}},
        {"type": "text", "from": {"data": "truthLab"}, "encode": {"update": {
            "x": {"signal": "gutterL + (datum.inside ? scale('x', datum.start) + 5 : (datum.flip ? scale('x', datum.start) - 5 : scale('x', datum.end) + 5))"},
            "align": {"signal": "!datum.inside && datum.flip ? 'right' : 'left'"},
            "y": {"signal": "headerH + 4 * laneH + 6 + laneH * 0.21 + 3.5"}, "text": {"field": "txt"}, "fill": v(INK), "fontSize": v(9.5),
            "font": v(MONO), "tooltip": {"field": "tip"}}}},

        {"type": "rule", "from": {"data": "anom"}, "encode": {"update": {
            "x": {"signal": "gutterL + scale('x', datum.t)"},
            "y": {"signal": "headerH + laneH * 0.28"}, "y2": {"signal": "headerH + laneH * 0.72"},
            "stroke": v(WARN), "strokeWidth": v(1), "strokeOpacity": v(0.55), "tooltip": {"field": "tip"}}}},
        {"type": "symbol", "from": {"data": "pts"}, "encode": {"update": {
            "x": {"signal": "gutterL + scale('x', datum.t)"}, "y": {"signal": ly},
            "shape": {"field": "shape"}, "size": {"field": "sz"}, "fill": {"field": "col"},
            "stroke": {"signal": "datum.shape == 'cross' ? datum.col : '%s'" % BG}, "strokeWidth": v(1.5),
            "tooltip": {"field": "tip"}}}},
        {"type": "text", "from": {"data": "lbl"}, "encode": {"update": {
            "x": {"signal": "gutterL + scale('x', datum.t) + (%s ? -9 : 9)" % near_right},
            "align": {"signal": "%s ? 'right' : 'left'" % near_right},
            "y": {"signal": ly + " + (datum.pos == 1 ? 15 : -7)"},
            "text": {"field": "labS"}, "fill": v(INK), "fontSize": v(9.5), "font": v(MONO),
            "tooltip": {"signal": "datum.cn > 1 ? {'Gabungan': datum.cn + ' event berdekatan', 'Pertama': datum.ev + ' ' + timeFormat(datum.t, '%H:%M:%S')} : datum.tip"}}}},
        {"type": "group", "encode": {"update": {
            "x": {"signal": "gutterL"}, "y": {"signal": "headerH + %d * laneH + 1" % len(LANES)},
            "width": {"signal": "plotW"}, "height": v(0)}},
         "axes": [{"orient": "bottom", "scale": "x", "encode": {"labels": {"update": {"text": {"signal": "timeFormat(datum.value, (tmax - tmin) < 180000 ? '%H:%M:%S' : ((tmax - tmin) < 129600000 ? '%H:%M' : '%d %b %H:%M'))"}}}}, "labelColor": INK3, "labelFontSize": 9.5,
                   "labelFont": MONO, "domainColor": LINE, "tickColor": LINE, "tickSize": 4,
                   "tickCount": {"signal": "max(2, floor(plotW / 90))"}, "labelFlush": 40, "labelOverlap": True}]},
        {"type": "group", "encode": {"update": {"x": {"signal": "gutterL"}, "y": {"signal": "height - 18"}}},
         "marks": [
             {"type": "symbol", "from": {"data": "legend"}, "encode": {"update": {
                 "x": {"field": "off", "offset": 6}, "y": {"signal": "(datum.row - legRows + 1) * 14 - 3"}, "shape": {"field": "shape"},
                 "size": v(40), "fill": {"field": "c"}, "stroke": {"field": "c"},
                 "fillOpacity": {"signal": "datum.o || 1"},
                 "strokeWidth": {"signal": "datum.shape == 'cross' || datum.shape == 'stroke' || datum.o ? 1.5 : 0"}}}},
             {"type": "text", "from": {"data": "legend"}, "encode": {"update": {
                 "x": {"field": "off", "offset": 15}, "y": {"signal": "(datum.row - legRows + 1) * 14 + 1"}, "text": {"field": "t"},
                 "fill": v(INK2), "fontSize": v(9.5), "font": v(MONO)}}}]},
    ]
    return s


# ======================================================================
# 4) Statistik insiden · Kokpit (8 kartu 4×2 + respons median per insiden)
# ======================================================================
TILES = [  # key, label, warna status, sub_key, sub_label
    ("DOS_CONFIRMED", "DoS terkonfirmasi", CRIT, "RECOVERY_COMPLETE", "pulih"),
    ("AUTO_BLOCK", "Auto block", BLOCK, "AUTO_BLOCK_FAILED", "gagal"),
    ("BLOCK_EXTENDED", "Blokir diperpanjang", BLOCK, "BLOCK_EXPIRED", "berakhir"),
    ("TELEGRAM_ALERT_SENT", "Alert Telegram", INFO, "TELEGRAM_ALERT_FAILED", "gagal"),
    ("IGNORE_APPLIED", "IGNORE operator", WARN, "EXPIRED_NO_ACTION", "tanpa respons"),
    ("UNBLOCK_APPLIED", "Unblock manual", GOOD, "BLOCK_NO_LONGER_ACTIVE", "hilang sendiri"),
    ("ANOMALY_DETECTED", "Episode anomali ML", WARN, "ANOMALY_CLEARED", "clear"),
    ("_SUPPRESSED", "Ditahan filter stateful", GOOD, "_RATE", "dari episode"),
]
RESP_SHORT = ["anomali → DoS", "→ Telegram", "→ blokir", "→ pulih"]
RESP_EVS = ["DOS_CONFIRMED", "TELEGRAM_ALERT_SENT", "AUTO_BLOCK", "RECOVERY_COMPLETE"]
RESP = [  # field, label, warna, tooltip
    ("a2c", "anomali → konfirmasi", WARN, "ANOMALY_DETECTED → DOS_CONFIRMED (case sama)"),
    ("c2t", "konfirmasi → Telegram", INFO, "DOS_CONFIRMED → TELEGRAM_ALERT_SENT"),
    ("c2b", "konfirmasi → blokir", BLOCK, "DOS_CONFIRMED → AUTO_BLOCK (nftables)"),
    ("c2r", "konfirmasi → pulih", GOOD, "DOS_CONFIRMED → RECOVERY_COMPLETE (ESP32 normal lagi)"),
]


def spec_counts():
    s = base("GARDA-IoT · statistik insiden + respons median")
    s["signals"] = [
        {"name": "headerH", "value": 28}, {"name": "gap", "value": 10},
        {"name": "cols", "update": "width >= 640 ? 4 : 2"},
        {"name": "rows", "update": "ceil(%d / cols)" % len(TILES)},
        {"name": "tw", "update": "(width - (cols - 1) * gap) / cols"},
        {"name": "respH", "update": "height >= 300 ? 64 : 0"},
        {"name": "respY", "update": "height - respH"},
        {"name": "tilesB", "update": "respH > 0 ? respY - 30 : height"},
        {"name": "th", "update": "max(18, (tilesB - headerH - (rows - 1) * gap) / rows)"},
        {"name": "tall", "update": "th >= 64"},
        {"name": "numSize", "update": "clamp(th * 0.3, 15, 30)"},
        {"name": "nA", "update": "length(data('cA')) ? data('cA')[0].doc_count : 0"},
        {"name": "nC", "update": "length(data('cC')) ? data('cC')[0].doc_count : 0"},
        {"name": "nH", "update": "length(data('cH')) ? data('cH')[0].doc_count : 0"},
        {"name": "M", "update": "length(data('med')) ? data('med')[0] : {}"},
        {"name": "nCase", "update": "M.n || 0"},
        {"name": "rw", "update": "(width - 3 * gap) / 4"},
    ]
    resp_vals = [{"i": i, "f": f, "label": lab, "short": RESP_SHORT[i], "c": c, "tip": tip} for i, (f, lab, c, tip) in enumerate(RESP)]
    s["data"] = [
        dict(name="cnt", **es({
            "size": 0, "query": {"bool": {"must": [{"term": {"rule.groups": "garda_iot"}},
                                                    {"exists": {"field": "data.event_name"}}, TF]}},
            "aggs": {"ev": {"terms": {"field": "data.event_name", "size": 60}}}}, prop="aggregations.ev.buckets")),
        {"name": "cA", "source": "cnt", "transform": [{"type": "filter", "expr": "datum.key == 'ANOMALY_DETECTED'"}]},
        {"name": "cC", "source": "cnt", "transform": [{"type": "filter", "expr": "datum.key == 'DOS_CONFIRMED'"}]},
        {"name": "cH", "source": "cnt", "transform": [{"type": "filter", "expr": "datum.key == 'DOS_CONFIRM_HELD'"}]},
        {"name": "tiles", "values": [{"i": i, "key": k, "label": lab, "c": c, "sk": sk, "sl": sl}
                                     for i, (k, lab, c, sk, sl) in enumerate(TILES)],
         "transform": [
             {"type": "lookup", "from": "cnt", "key": "key", "fields": ["key"], "values": ["doc_count"], "as": ["n0"], "default": 0},
             {"type": "lookup", "from": "cnt", "key": "key", "fields": ["sk"], "values": ["doc_count"], "as": ["s0"], "default": 0},
             {"type": "formula", "as": "n", "expr": "datum.key == '_SUPPRESSED' ? max(0, nA - nC) : datum.n0"},
             {"type": "formula", "as": "sub", "expr": "datum.sk == '_RATE' ? ((nA > 0 ? format(max(0, nA - nC) / nA, '.1%') : '–') + ' ' + datum.sl) : (datum.sl + ' ' + datum.s0 + (datum.key == 'DOS_CONFIRMED' && nH > 0 ? ' · ditahan ' + nH : ''))"},
             {"type": "formula", "as": "cx", "expr": "(datum.i % cols) * (tw + gap)"},
             {"type": "formula", "as": "cy", "expr": "headerH + floor(datum.i / cols) * (th + gap)"}]},
        # waktu respons per insiden: event dihubungkan lewat case_id
        dict(name="rev", **es({
            "size": 500, "query": {"bool": {"must": [{"term": {"rule.groups": "garda_iot"}},
                                                      {"terms": {"data.event_name": RESP_EVS}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.timestamp", "data.event_name", "data.case_id"]})),
        dict(name="anom", **es({
            "size": 1500, "query": {"bool": {"must": [{"term": {"rule.groups": "garda_iot"}},
                                                       {"term": {"data.event_name": "ANOMALY_DETECTED"}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.timestamp", "data.event_name", "data.case_id"]})),
        {"name": "cases", "source": ["rev", "anom"], "transform": [
            {"type": "formula", "as": "ev", "expr": "datum._source.data.event_name"},
            {"type": "formula", "as": "case", "expr": "datum._source.data.case_id || ''"},
            {"type": "formula", "as": "t", "expr": "time(toDate(datum._source.data.timestamp || datum._source.timestamp))"},
            {"type": "filter", "expr": "datum.case != '' && datum.case != 'null' && isFinite(datum.t)"},
            {"type": "pivot", "groupby": ["case"], "field": "ev", "value": "t", "op": "min"},
            {"type": "filter", "expr": "isValid(datum.DOS_CONFIRMED)"},
            {"type": "formula", "as": "a2c", "expr": "isValid(datum.ANOMALY_DETECTED) && datum.DOS_CONFIRMED >= datum.ANOMALY_DETECTED ? (datum.DOS_CONFIRMED - datum.ANOMALY_DETECTED) / 1000 : null"},
            {"type": "formula", "as": "c2t", "expr": "isValid(datum.TELEGRAM_ALERT_SENT) && datum.TELEGRAM_ALERT_SENT >= datum.DOS_CONFIRMED ? (datum.TELEGRAM_ALERT_SENT - datum.DOS_CONFIRMED) / 1000 : null"},
            {"type": "formula", "as": "c2b", "expr": "isValid(datum.AUTO_BLOCK) && datum.AUTO_BLOCK >= datum.DOS_CONFIRMED ? (datum.AUTO_BLOCK - datum.DOS_CONFIRMED) / 1000 : null"},
            {"type": "formula", "as": "c2r", "expr": "isValid(datum.RECOVERY_COMPLETE) && datum.RECOVERY_COMPLETE >= datum.DOS_CONFIRMED ? (datum.RECOVERY_COMPLETE - datum.DOS_CONFIRMED) / 1000 : null"}]},
        {"name": "med", "source": "cases", "transform": [
            {"type": "aggregate", "ops": ["count", "median", "median", "median", "median", "valid", "valid", "valid", "valid"],
             "fields": [None, "a2c", "c2t", "c2b", "c2r", "a2c", "c2t", "c2b", "c2r"],
             "as": ["n", "a2c", "c2t", "c2b", "c2r", "na2c", "nc2t", "nc2b", "nc2r"]}]},
        {"name": "resp", "values": resp_vals, "transform": [
            {"type": "formula", "as": "m", "expr": "M[datum.f]"},
            {"type": "formula", "as": "k", "expr": "M['n' + datum.f] || 0"},
            {"type": "formula", "as": "val", "expr": "isValid(datum.m) && isFinite(datum.m) ? format(datum.m, datum.m >= 100 ? ',.0f' : '.1f') : '–'"},
            {"type": "formula", "as": "rx", "expr": "datum.i * (rw + gap)"}]},
    ]
    resp_marks = [
        T(0, "=respY - 10", "nCase > 0 ? 'RESPONS MEDIAN · ' + nCase + ' INSIDEN' : (width >= 600 ? 'RESPONS MEDIAN · belum ada DoS terkonfirmasi' : 'RESPONS MEDIAN · belum ada DoS')", 10.5,
          INK2, 600, limit="=width * 0.6", opacity="=respH > 0 ? 1 : 0"),
        T("=width", "=respY - 10", "width >= 600 ? 'dihubungkan lewat case_id' : 'per case_id'", 10, INK3, 400, align="right", font=MONO, limit="=width * 0.38",
          opacity="=respH > 0 ? 1 : 0"),
        {"type": "rect", "from": {"data": "resp"}, "encode": {"update": {
            "x": {"field": "rx"}, "y": {"signal": "respY"}, "width": {"signal": "rw"}, "height": {"signal": "respH"},
            "fill": v(CARD), "stroke": v(LINE), "strokeWidth": v(1), "cornerRadius": v(8),
            "opacity": {"signal": "respH > 0 ? 1 : 0"},
            "tooltip": {"signal": "respH > 0 ? {'Metrik': datum.tip, 'Median (s)': datum.val, 'Dari insiden': datum.k} : null"}}}},
        {"type": "symbol", "from": {"data": "resp"}, "encode": {"update": {
            "x": {"field": "rx", "offset": 16}, "y": {"signal": "respY + 19"}, "size": v(30), "fill": {"field": "c"},
            "opacity": {"signal": "respH > 0 ? 1 : 0"}}}},
        {"type": "text", "from": {"data": "resp"}, "encode": {"update": {
            "x": {"field": "rx", "offset": 24}, "y": {"signal": "respY + 23"},
            "text": {"signal": "rw - 34 >= length(datum.label) * 6.2 ? datum.label : datum.short"}, "fill": v(INK2),
            "fontSize": v(11), "font": v(SANS), "limit": {"signal": "rw - 34"}, "opacity": {"signal": "respH > 0 ? 1 : 0"}}}},
        {"type": "text", "from": {"data": "resp"}, "encode": {"update": {
            "x": {"field": "rx", "offset": 12}, "y": {"signal": "respY + respH - 13"}, "text": {"field": "val"},
            "fill": {"signal": "datum.val == '–' ? '%s' : '%s'" % (INK3, INK)}, "fontSize": v(20), "fontWeight": v(600), "font": v(MONO),
            "opacity": {"signal": "respH > 0 ? 1 : 0"}}}},
        {"type": "text", "from": {"data": "resp"}, "encode": {"update": {
            "x": {"signal": "datum.rx + 12 + %s + 4" % mono_w("length(datum.val)", 20)}, "y": {"signal": "respY + respH - 13"},
            "text": {"signal": "datum.val == '–' ? '' : 's'"}, "fill": v(INK3), "fontSize": v(11), "font": v(MONO),
            "opacity": {"signal": "respH > 0 ? 1 : 0"}}}},
        {"type": "text", "from": {"data": "resp"}, "encode": {"update": {
            "x": {"signal": "datum.rx + rw - 12"}, "y": {"signal": "respY + respH - 13"}, "align": v("right"),
            "text": {"signal": "datum.k > 0 ? 'n=' + datum.k : ''"}, "fill": v(INK3), "fontSize": v(10), "font": v(MONO),
            "opacity": {"signal": "respH > 0 && rw >= 140 ? 1 : 0"}}}},
    ]
    s["marks"] = [
        T(0, 14, "'STATISTIK INSIDEN'", 13, INK, 700, name="title"),
        T("=width", 14, "'rentang dashboard'", 10.5, INK3, 400, align="right", font=MONO),
        {"type": "rect", "from": {"data": "tiles"}, "encode": {"update": {
            "x": {"field": "cx"}, "y": {"field": "cy"}, "width": {"signal": "tw"}, "height": {"signal": "th"},
            "fill": v(CARD), "stroke": v(LINE), "strokeWidth": v(1), "cornerRadius": v(8)}}},
        {"type": "symbol", "from": {"data": "tiles"}, "encode": {"update": {
            "x": {"field": "cx", "offset": 16}, "y": {"field": "cy", "offset": 19}, "size": v(30),
            "fill": {"signal": "datum.n > 0 ? datum.c : '%s'" % LINE}}}},
        {"type": "text", "from": {"data": "tiles"}, "encode": {"update": {
            "x": {"field": "cx", "offset": 25}, "y": {"field": "cy", "offset": 23}, "text": {"field": "label"},
            "fill": v(INK2), "fontSize": v(11.5), "fontWeight": v(500), "font": v(SANS),
            "limit": {"signal": "tall ? tw - 36 : tw - 46 - length(datum.n + '') * 9.5"}}}},
        {"type": "text", "from": {"data": "tiles"}, "encode": {"update": {
            "x": {"signal": "tall ? datum.cx + 14 : datum.cx + tw - 12"}, "align": {"signal": "tall ? 'left' : 'right'"},
            "y": {"signal": "tall ? datum.cy + th - 30 : datum.cy + 23"}, "text": {"signal": "format(datum.n, ',d')"},
            "fill": {"signal": "datum.n > 0 ? '%s' : '%s'" % (INK, INK3)},
            "fontSize": {"signal": "tall ? numSize : 15"}, "fontWeight": v(600), "font": v(MONO)}}},
        {"type": "text", "from": {"data": "tiles"}, "encode": {"update": {
            "x": {"field": "cx", "offset": 14}, "y": {"signal": "datum.cy + th - 12"}, "text": {"field": "sub"},
            "fill": v(INK3), "fontSize": v(10.5), "font": v(MONO), "limit": {"signal": "tw - 26"},
            "opacity": {"signal": "tall ? 1 : 0"}}}},
    ] + resp_marks
    return s


# ======================================================================
# 5) Tabel gaya terminal (log insiden & telemetri mentah)
# ======================================================================
def table_spec(desc, title, data_def, columns, right_txt, row_h=25, empty="Tidak ada data"):
    """columns: dict(id, head, w (None=flex), min_w (lebar view minimal agar kolom tampil),
    align, kind ('text'|'dot'), expr (teks), color (expr warna teks), dotc (expr warna titik),
    font, limit_flex)"""
    s = base(desc)
    sig = [{"name": "headerH", "value": 30}, {"name": "theadH", "value": 22}, {"name": "rowH", "value": row_h},
           {"name": "maxRows", "update": "max(1, floor((height - headerH - theadH) / rowH))"},
           {"name": "nAll", "update": "length(data('all'))"},
           {"name": "nShown", "update": "length(data('rows'))"}]
    prev = "0"
    fixed_terms = []
    for c in columns:
        vis = "(width >= %d)" % c.get("min_w", 0)
        sig.append({"name": "vis_" + c["id"], "update": vis})
        if c["w"] is not None:
            fixed_terms.append("(vis_%s ? %d : 0)" % (c["id"], c["w"]))
    flex = [c for c in columns if c["w"] is None]
    sig.append({"name": "flexW", "update": "max(80, width - (%s))" % " + ".join(fixed_terms)})
    for c in columns:
        sig.append({"name": "x_" + c["id"], "update": prev})
        wexpr = "flexW" if c["w"] is None else str(c["w"])
        sig.append({"name": "w_" + c["id"], "update": "vis_%s ? %s : 0" % (c["id"], wexpr)})
        prev = "x_%s + w_%s" % (c["id"], c["id"])
    s["signals"] = sig
    s["data"] = [data_def, {"name": "rows", "source": "all", "transform": [{"type": "filter", "expr": "datum.rn < maxRows"}]}]
    marks = [
        T(0, 14, "'%s'" % title, 13, INK, 700, name="title"),
        T("=width", 14, right_txt, 10.5, INK3, 400, align="right", font=MONO, limit="=width * 0.6", name="hdr_right"),
        R(0, "=headerH", "=width", "=theadH", CARD, radius=6),
        hline(0, "=width", "=headerH + theadH", LINE),
        # baris selang-seling
        {"type": "rect", "from": {"data": "rows"}, "encode": {"update": {
            "x": v(0), "width": {"signal": "width"}, "y": {"signal": "headerH + theadH + datum.rn * rowH"},
            "height": {"signal": "rowH"}, "fill": {"signal": "datum.rn % 2 ? '" + CARD2 + "' : '" + BG + "'"},
            "tooltip": {"field": "tip"}}}},
        {"type": "rule", "from": {"data": "rows"}, "encode": {"update": {
            "x": v(0), "x2": {"signal": "width"}, "y": {"signal": "headerH + theadH + (datum.rn + 1) * rowH"},
            "stroke": v(GRIDS), "strokeWidth": v(1)}}},
        T(12, "=headerH + theadH + 22", "nAll ? '' : '%s'" % empty, 11.5, INK2, 400),
    ]
    for c in columns:
        right = c.get("align") == "right"
        hx = "x_%s + w_%s - 10" % (c["id"], c["id"]) if right else "x_%s + 10" % c["id"]
        marks.append(T("=" + hx, "=headerH + 15", "'%s'" % c["head"], 9.5, INK3, 500, align="right" if right else "left",
                       font=MONO, opacity="=vis_%s ? 1 : 0" % c["id"], limit="=max(0, w_%s - 14)" % c["id"]))
        tx = hx
        if c.get("kind") == "dot":
            marks.append({"type": "symbol", "from": {"data": "rows"}, "encode": {"update": {
                "x": {"signal": "x_%s + 14" % c["id"]}, "y": {"signal": "headerH + theadH + datum.rn * rowH + rowH / 2"},
                "size": v(30), "fill": {"signal": c["dotc"]}, "opacity": {"signal": "vis_%s ? 1 : 0" % c["id"]}}}})
            tx = "x_%s + 24" % c["id"]
        marks.append({"type": "text", "from": {"data": "rows"}, "encode": {"update": {
            "x": {"signal": tx}, "y": {"signal": "headerH + theadH + datum.rn * rowH + rowH / 2 + 4"},
            "text": {"signal": c["expr"]}, "align": v("right" if right else "left"),
            "fill": {"signal": c.get("color", "'%s'" % DATA)}, "fontSize": v(c.get("size", 11)),
            "font": v(c.get("font", MONO)), "fontWeight": v(c.get("weight", 400)),
            "limit": {"signal": "max(0, w_%s - %d)" % (c["id"], 34 if c.get("kind") == "dot" else 18)},
            "opacity": {"signal": "vis_%s ? 1 : 0" % c["id"]}}}})
    s["marks"] = marks
    return s


INC_DETAIL = {
    "DOS_CONFIRM_HELD": "(d.xai_reason && d.xai_reason != 'unavailable') ? 'ditahan: trafik masuk ' + format(toNumber(d.flow_pps) || 0, '.1f') + ' pps (< ' + format(toNumber(d.flow_min_pps) || 5, '.0f') + ') · ML melihat: ' + d.xai_reason : 'ditahan: ' + (d.attack_counter || '?') + ' sampel DoS dari ML, trafik masuk ' + format(toNumber(d.flow_pps) || 0, '.1f') + ' pps (< ' + format(toNumber(d.flow_min_pps) || 5, '.0f') + ') · kemungkinan gangguan WiFi'",
    "DOS_CONFIRMED": "(d.xai_reason && d.xai_reason != 'unavailable') ? 'DoS terkonfirmasi (' + (d.attack_counter || '?') + ' sampel) · XAI: ' + d.xai_reason + (d.mitre && d.mitre.ics ? ' · ' + d.mitre.ics.id + ' / ' + d.mitre.enterprise.id : '') : 'DoS terkonfirmasi setelah ' + (d.attack_counter || '?') + ' sampel beruntun · RTT ' + (d.rtt_ms || '?') + ' ms · RF ' + upper(d.rf_prediction || '-') + ' / XGB ' + upper(d.xgb_prediction || '-')",
    "AUTO_BLOCK": "'nftables memblokir ' + (d.src_ip || '?') + ' selama ' + (d.block_duration_seconds ? %s : '?') + (toNumber(d.offender_strike) > 1 ? ' · pelaku berulang, pelanggaran ke-' + d.offender_strike + ' (durasi dinaikkan)' : (d.offender_strike ? ' · pelanggaran ke-1' : '')) + ' · hasil ' + (d.result || '-')" % dur("d.block_duration_seconds"),
    "AUTO_BLOCK_FAILED": "'auto-block GAGAL · ' + (d.detail || d.result || '')",
    "BLOCK_EXTENDED": "'penyerang masih mengirim ' + format(toNumber(d.dropped_pps) || 0, '.1f') + ' pps · blokir diperpanjang ' + (d.new_timeout_seconds ? %s : '?') + ' (umur ' + format(toNumber(d.block_age_seconds) || 0, '.0f') + ' s)'" % dur("d.new_timeout_seconds"),
    "BLOCK_EXPIRED": "'blokir berakhir setelah ' + format(toNumber(d.observed_block_duration_seconds) || 0, '.0f') + ' s' + (d.configured_block_seconds ? ' (durasi blokir ' + %s + ')' : '') + ' · ' + (d.reason || '')" % dur("d.configured_block_seconds"),
    "RECOVERY_COMPLETE": "'ESP32 pulih · ' + (d.recovery_counter || '?') + ' sampel normal beruntun'",
    "TELEGRAM_ALERT_SENT": "'alert terkirim ke operator · latensi ' + format(toNumber(d.delivery_latency_seconds) || 0, '.1f') + ' s'",
    "TELEGRAM_FOLLOWUP_SENT": "'laporan lanjutan (' + (d.kind || '-') + ') terkirim · ' + format(toNumber(d.delivery_latency_seconds) || 0, '.1f') + ' s'",
    "TELEGRAM_ALERT_FAILED": "'alert Telegram GAGAL · ' + (d.detail || '')",
    "EXPIRED_NO_ACTION": "'operator tidak merespons dalam batas waktu keputusan'",
    "IGNORE_APPLIED": "'operator memilih IGNORE · ' + (d.ignore_action || '')",
    "IGNORE_REQUEST": "'operator meminta IGNORE'",
    "UNBLOCK_APPLIED": "d.reason == 'operator_reset' ? 'blokir dicabut (reset riwayat oleh operator)' : 'blokir dicabut manual'",
    "OFFENDER_RESET": "'riwayat pelanggaran ' + (d.src_ip || '?') + ' direset operator · ' + (d.removed_strikes || 0) + ' pelanggaran dihapus' + (d.block_removed == 'true' ? ' · blokir dicabut' : '') + ' · blokir berikutnya ' + (d.next_block_seconds ? %s : '?')" % dur("d.next_block_seconds"),
    "LABEL_CHANGED": "'label eksperimen ' + (d.previous_label || '?') + ' → ' + (d.label || '?') + (d.scenario && d.scenario != 'null' ? ' · ' + d.scenario : '')",
    "TELEGRAM_POLL_ERROR": "'koneksi Telegram bermasalah · ' + (d.detail || '')",
    "TELEGRAM_CONTROLLER_STARTED": "'pengendali Telegram aktif'",
}
INC_COL = {"DOS_CONFIRMED": CRIT, "DOS_CONFIRM_HELD": WARN, "AUTO_BLOCK_FAILED": CRIT, "TELEGRAM_ALERT_FAILED": CRIT, "IGNORE_FAILED": CRIT,
           "AUTO_BLOCK": BLOCK, "BLOCK_EXTENDED": BLOCK_HI, "TELEGRAM_ALERT_SENT": INFO, "BLOCK_EXPIRED": INK2,
           "RECOVERY_COMPLETE": GOOD, "UNBLOCK_APPLIED": GOOD, "OFFENDER_RESET": GOOD, "IGNORE_APPLIED": WARN, "IGNORE_REQUEST": WARN,
           "EXPIRED_NO_ACTION": WARN, "TELEGRAM_POLL_ERROR": WARN}


def spec_incidents():
    detail = "(datum._source.rule.description || datum.ev)"
    for k, e in reversed(list(INC_DETAIL.items())):
        detail = "(datum.ev == '%s' ? %s : %s)" % (k, e.replace("d.", "datum.d."), detail)
    data_def = dict(name="all", **es({
        "size": 120, "query": {"bool": {
            "must": [{"term": {"rule.groups": "garda_iot"}}, {"exists": {"field": "data.event_name"}}, TF],
            "must_not": [{"term": {"rule.id": "100151"}},
                         {"terms": {"data.event_name": ["STATE_TRANSITION", "ANOMALY_DETECTED", "ANOMALY_CLEARED"]}}]}},
        "sort": [{"timestamp": {"order": "desc"}}], "_source": ["timestamp", "data", "rule.level", "rule.description"]}),
        transform=[
            {"type": "formula", "as": "d", "expr": "datum._source.data"},
            {"type": "formula", "as": "t", "expr": "toDate(datum.d.timestamp || datum._source.timestamp)"},
            {"type": "formula", "as": "ev", "expr": "datum.d.event_name"},
            {"type": "formula", "as": "lvl", "expr": "toNumber(datum._source.rule.level)"},
            {"type": "formula", "as": "case", "expr": "datum.d.case_id && datum.d.case_id != 'null' ? datum.d.case_id : ''"},
            {"type": "formula", "as": "src", "expr": "datum.d.src_ip && datum.d.src_ip != 'unknown' ? datum.d.src_ip : (datum.d.source_ip || '')"},
            {"type": "formula", "as": "dst", "expr": "datum.d.target_ip || ''"},
            {"type": "formula", "as": "detail", "expr": detail},
            {"type": "window", "sort": {"field": "t", "order": "descending"}, "ops": ["row_number"], "as": ["rn1"]},
            {"type": "formula", "as": "rn", "expr": "datum.rn1 - 1"},
            {"type": "formula", "as": "tip", "expr": "(datum.ev == 'DOS_CONFIRMED' && datum.d.mitre && datum.d.mitre.ics) ? {'Event': datum.ev, 'Keterangan': datum.detail, 'Waktu': timeFormat(datum.t, '%d %b %Y %H:%M:%S.%L'), 'Case': datum.case || '-', 'Sumber': datum.src || '-', 'Target': datum.dst || '-', 'Level rule': datum.lvl, 'MITRE ATT&CK': datum.d.mitre.ics.id + ' ' + datum.d.mitre.ics.technique + ' (ICS) · ' + datum.d.mitre.enterprise.id + ' (Enterprise, ' + datum.d.mitre.enterprise.tactic + ')', 'Rule': datum._source.rule.description} : {'Event': datum.ev, 'Keterangan': datum.detail, 'Waktu': timeFormat(datum.t, '%d %b %Y %H:%M:%S.%L'), 'Case': datum.case || '-', 'Sumber': datum.src || '-', 'Target': datum.dst || '-', 'Level rule': datum.lvl, 'Rule': datum._source.rule.description}"},
        ])
    lvl_col = "datum.lvl >= 10 ? '%s' : (datum.lvl >= 7 ? '%s' : (datum.lvl >= 5 ? '%s' : '%s'))" % (CRIT, SERI, WARN, MUTE)
    cols = [
        dict(id="t", head="WAKTU", w=104, expr="timeFormat(datum.t, '%H:%M:%S.%L')"),
        dict(id="ev", head="EVENT", w=214, kind="dot", dotc=lookup("datum.ev", list(INC_COL), list(INC_COL.values()), "'%s'" % INK3),
             expr="datum.ev", color="'%s'" % INK),
        dict(id="case", head="CASE", w=82, min_w=760, expr="datum.case ? '#' + slice(datum.case, -6) : '—'"),
        dict(id="src", head="SUMBER → TARGET", w=188, min_w=900,
             expr="(datum.src || '—') + (datum.dst ? ' → ' + datum.dst : '')"),
        dict(id="lvl", head="LVL", w=58, kind="dot", dotc=lvl_col, expr="datum.lvl + ''", color="'%s'" % INK2),
        dict(id="det", head="KETERANGAN", w=None, expr="datum.detail", color="'%s'" % INK, font=SANS, size=11.5),
    ]
    return table_spec("GARDA-IoT · log insiden", "LOG INSIDEN", data_def, cols,
                      "nShown + ' dari ' + (nAll >= 120 ? '120+' : nAll) + ' event · terbaru di atas · log lengkap: Discover › GARDA · Log insiden'",
                      empty="Belum ada event insiden di rentang waktu ini")


def spec_rawtable():
    data_def = dict(name="all", **es({
        "size": 60, "query": {"bool": {"must": [{"term": {"rule.id": "100151"}}, TF]}},
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ["timestamp", "data.timestamp", "data.final_state", "data.interval_ms", "data.rtt_ms",
                    "data.jitter_ms", "data.packet_rate_pps", "data.rf_prediction", "data.xgb_prediction",
                    "data.attack_counter", "data.attack_threshold", "data.ips_action", "data.src_ip",
                    "data.attribution", "data.temporary_status", "data.label"]}),
        transform=[
            {"type": "formula", "as": "d", "expr": "datum._source.data"},
            {"type": "formula", "as": "t", "expr": "toDate(datum.d.timestamp || datum._source.timestamp)"},
            {"type": "window", "sort": {"field": "t", "order": "descending"}, "ops": ["row_number"], "as": ["rn1"]},
            {"type": "formula", "as": "rn", "expr": "datum.rn1 - 1"},
            {"type": "formula", "as": "tip", "expr": "{'Waktu': timeFormat(datum.t, '%d %b %Y %H:%M:%S.%L'), 'State': datum.d.final_state, 'Status sementara': datum.d.temporary_status, 'Label': datum.d.label, 'Sumber': datum.d.src_ip + ' (' + datum.d.attribution + ')'}"},
        ])
    st_short = lookup("datum.d.final_state", list(STATE_SHORT), list(STATE_SHORT.values()), "datum.d.final_state")
    pred_col = "'%s'" % DATA
    cols = [
        dict(id="t", head="WAKTU", w=104, expr="timeFormat(datum.t, '%H:%M:%S.%L')"),
        dict(id="st", head="STATE IDS", w=150, kind="dot", dotc=state_col("datum.d.final_state"), expr=st_short,
             color="'%s'" % INK),
        dict(id="iv", head="INTERVAL ms", w=96, align="right", expr="format(toNumber(datum.d.interval_ms), ',.0f')"),
        dict(id="rtt", head="RTT ms", w=70, align="right", expr="format(toNumber(datum.d.rtt_ms), ',.0f')"),
        dict(id="jit", head="JITTER ms", w=86, align="right", expr="format(toNumber(datum.d.jitter_ms), ',.0f')"),
        dict(id="pps", head="PAKET pps", w=86, align="right", expr="format(toNumber(datum.d.packet_rate_pps), '.1f')"),
        dict(id="ml", head="RF / XGB", w=118, min_w=820,
             expr="lower(datum.d.rf_prediction || '-') + ' / ' + lower(datum.d.xgb_prediction || '-')",
             color="(datum.d.rf_prediction == 'dos' || datum.d.xgb_prediction == 'dos') ? '%s' : %s" % (SERI, pred_col)),
        dict(id="atk", head="COUNTER", w=78, min_w=900, align="right",
             expr="(datum.d.attack_counter || 0) + '/' + (datum.d.attack_threshold || 10)"),
        dict(id="ips", head="AKSI IPS", w=150, min_w=1060, expr="datum.d.ips_action || '-'", color="'%s'" % INK2),
        dict(id="src", head="SUMBER", w=None,
             expr="datum.d.src_ip && datum.d.src_ip != 'unknown' ? datum.d.src_ip + ' (' + datum.d.attribution + ')' : '—'",
             color="'%s'" % INK2),
    ]
    return table_spec("GARDA-IoT · telemetri mentah", "TELEMETRI MENTAH", data_def, cols,
                      "nShown + ' sampel terbaru · log lengkap: Discover › GARDA · Telemetri mentah'",
                      row_h=24, empty="Belum ada telemetri di rentang waktu ini")



# ======================================================================
# 6) Analisis ancaman · Kokpit: XAI | MITRE ATT&CK di atas, tangga blokir di bawah
# ======================================================================
XAI_FEATS = [  # nama fitur model, label, satuan, format
    ("packet_rate", "Laju paket", "pps", ".1f"), ("rtt_ms", "RTT", "ms", ".0f"),
    ("jitter_ms", "Jitter", "ms", ".0f"), ("interval_ms", "Interval", "ms", ".0f")]
TECHS = [  # key, id, nama, sub, sub pendek, satuan hitungan
    ("ics", "T0814", "Denial of Service", "ICS · Inhibit Response Function · TA0107", "ICS · TA0107", "insiden"),
    ("ent", "T1499.002", "Service Exhaustion Flood", "Enterprise · Impact · TA0040", "Enterprise · TA0040", "insiden"),
    ("d3f", "D3-ITF", "Inbound Traffic Filtering", "D3FEND · Isolate · respons nftables", "D3FEND · Isolate", "blokir"),
]


def spec_threat():
    s = base("GARDA-IoT · analisis ancaman (XAI, MITRE ATT&CK, pelaku berulang)")
    tagged = {"bool": {"should": [{"exists": {"field": "data.mitre.ics.id"}}, {"exists": {"field": "data.d3fend.id"}}],
                       "minimum_should_match": 1}}
    s["data"] = [
        # insiden terakhir yang punya penjelasan XAI (konfirmasi DoS, atau yang ditahan gerbang trafik)
        dict(name="xe", **es({
            "size": 20, "query": {"bool": {"must": [
                {"term": {"rule.groups": "garda_iot"}},
                {"terms": {"data.event_name": ["DOS_CONFIRMED", "DOS_CONFIRM_HELD"]}},
                {"exists": {"field": "data.xai_reason"}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.timestamp", "data.event_name", "data.case_id", "data.src_ip", "data.xai",
                        "data.xai_reason", "data.xai_status", "data.flow_pps", "data.attack_counter"]}),
            transform=[{"type": "formula", "as": "ev", "expr": "datum._source.data.event_name"},
                       {"type": "formula", "as": "t", "expr": "toDate(datum._source.data.timestamp || datum._source.timestamp)"}]),
        {"name": "xc", "source": "xe", "transform": [{"type": "filter", "expr": "datum.ev == 'DOS_CONFIRMED'"}]},
        {"name": "xh", "source": "xe", "transform": [{"type": "filter", "expr": "datum.ev == 'DOS_CONFIRM_HELD'"}]},
        # hitungan event yang membawa tag MITRE (DOS_CONFIRMED) / D3FEND (AUTO_BLOCK)
        dict(name="tg", **es({
            "size": 0, "query": {"bool": {"must": [{"term": {"rule.groups": "garda_iot"}}, tagged, TF]}},
            "aggs": {"ev": {"terms": {"field": "data.event_name", "size": 20}}}}, prop="aggregations.ev.buckets")),
        # hitungan rule korelasi: 100126 pelaku berulang, 100127 kampanye, 100122 reset operator
        dict(name="rid", **es({
            "size": 0, "query": {"bool": {"must": [{"term": {"rule.groups": "garda_iot"}},
                                                    {"terms": {"rule.id": ["100121", "100122", "100126", "100127"]}}, TF]}},
            "aggs": {"r": {"terms": {"field": "rule.id", "size": 10}}}}, prop="aggregations.r.buckets")),
        # Auto Block terakhir yang membawa info tangga blokir
        dict(name="ab", **es({
            "size": 1, "query": {"bool": {"must": [
                {"term": {"rule.groups": "garda_iot"}}, {"term": {"data.event_name": "AUTO_BLOCK"}},
                {"exists": {"field": "data.offender_strike"}}, TF]}},
            "sort": [{"timestamp": {"order": "desc"}}],
            "_source": ["timestamp", "data.timestamp", "data.src_ip", "data.block_duration_seconds", "data.offender_strike",
                        "data.next_block_seconds", "data.block_ladder", "data.offender_window_hours", "data.escalated"]})),
        {"name": "feat", "values": [{"i": i, "f": f, "lab": lab, "unit": u, "fmt": fm} for i, (f, lab, u, fm) in enumerate(XAI_FEATS)],
         "transform": [
             {"type": "formula", "as": "o", "expr": "XF && XF[datum.f] ? XF[datum.f] : null"},
             {"type": "formula", "as": "share", "expr": "datum.o ? clamp(toNumber(datum.o.share) || 0, 0, 1) : 0"},
             {"type": "formula", "as": "rank", "expr": "datum.o && toNumber(datum.o.rank) >= 1 ? toNumber(datum.o.rank) : datum.i + 1"},
             {"type": "formula", "as": "dos", "expr": "datum.o ? datum.o.direction == 'dos' : false"},
             {"type": "formula", "as": "val", "expr": "datum.o ? format(toNumber(datum.o.value) || 0, datum.fmt) + ' ' + datum.unit : '–'"},
             {"type": "formula", "as": "base", "expr": "datum.o && isValid(datum.o.baseline) ? 'normal ' + format(toNumber(datum.o.baseline), datum.fmt) + (isValid(datum.o.ratio) ? ' · ×' + format(toNumber(datum.o.ratio), toNumber(datum.o.ratio) >= 10 ? '.0f' : '.1f') : '') : ''"},
             {"type": "formula", "as": "pct", "expr": "datum.o ? format(datum.share, '.0%') : ''"}]},
        {"name": "techs", "values": [{"i": i, "k": k, "id": tid, "name": nm, "sub": sub, "sub2": sub2, "unit": u}
                                     for i, (k, tid, nm, sub, sub2, u) in enumerate(TECHS)],
         "transform": [{"type": "formula", "as": "n", "expr": "datum.k == 'd3f' ? nBlk : nConf"}]},
        {"name": "lad", "transform": [{"type": "sequence", "start": 0, "stop": {"signal": "nLad"}},
                                      {"type": "formula", "as": "sec", "expr": "toNumber(ladArr[datum.data]) || 0"},
                                      {"type": "formula", "as": "txt", "expr": dur("datum.sec")}]},
    ]
    cnt = "(length(data('%s')) ? (indexof(pluck(data('%s'), 'key'), '%s') >= 0 ? data('%s')[indexof(pluck(data('%s'), 'key'), '%s')].doc_count : 0) : 0)"
    s["signals"] = [
        {"name": "gap", "value": 10}, {"name": "top", "value": 28},
        {"name": "hC", "update": "clamp((height - top) * 0.36, 100, 118)"},
        {"name": "H", "update": "height - top - gap - hC"},
        {"name": "yC", "update": "top + H + gap"},
        {"name": "cwA", "update": "floor((width - gap) * 0.54)"},
        {"name": "cwB", "update": "width - gap - cwA"},
        {"name": "cwC", "update": "width"},
        {"name": "xB", "update": "cwA + gap"},
        {"name": "metaLine", "update": "cwA < 430"},
        {"name": "mNarrow", "update": "cwB < 300"},
        {"name": "X", "update": "length(data('xc')) ? data('xc')[0] : (length(data('xh')) ? data('xh')[0] : null)"},
        {"name": "XD", "update": "X ? X._source.data : {}"},
        {"name": "XF", "update": "X && XD.xai && XD.xai.features ? XD.xai.features : null"},
        {"name": "isConf", "update": "X ? X.ev == 'DOS_CONFIRMED' : false"},
        {"name": "xCol", "update": "!X ? '%s' : (isConf ? '%s' : '%s')" % (INK3, CRIT, WARN)},
        {"name": "xHead", "update": "!X ? 'belum ada insiden dengan penjelasan XAI di rentang ini' : (isConf ? 'DoS TERKONFIRMASI' : 'DITAHAN GERBANG TRAFIK')"},
        {"name": "xMeta", "update": "X ? timeFormat(X.t, '%H:%M:%S') + (XD.case_id ? ' · #' + slice(XD.case_id, -6) : '') + (XD.src_ip && XD.src_ip != 'unknown' ? ' · ' + XD.src_ip : '') : ''"},
        {"name": "xFootL", "update": "!X ? 'penjelasan dihitung sekali per insiden di Raspberry Pi (TreeSHAP eksak RF + XGB)' : (XF ? 'P(DoS) RF ' + format(toNumber(XD.xai.p_dos_rf) || 0, '.2f') + ' · XGB ' + format(toNumber(XD.xai.p_dos_xgb) || 0, '.2f') + ' · ' + (XD.xai.window_samples || '?') + ' sampel · pembanding ' + replace(replace(XD.xai.baseline_source || '-', 'rolling_normal_n', 'normal n='), 'training_median_n', 'median latih n=') + ' · ' + format(toNumber(XD.xai.compute_ms) || 0, '.1f') + ' ms' : 'XAI tidak tersedia (' + (XD.xai_status || '-') + ')')"},
        {"name": "xFootS", "update": "!X ? 'TreeSHAP eksak RF + XGB, sekali per insiden' : (XF ? 'P(DoS) RF ' + format(toNumber(XD.xai.p_dos_rf) || 0, '.2f') + ' · XGB ' + format(toNumber(XD.xai.p_dos_xgb) || 0, '.2f') + ' · ' + (XD.xai.window_samples || '?') + ' sampel · ' + format(toNumber(XD.xai.compute_ms) || 0, '.0f') + ' ms' : 'XAI tidak tersedia')"},
        {"name": "xFootT", "update": "!X || !XF ? xFootS : 'P(DoS) RF ' + format(toNumber(XD.xai.p_dos_rf) || 0, '.2f') + ' · XGB ' + format(toNumber(XD.xai.p_dos_xgb) || 0, '.2f') + ' · ' + format(toNumber(XD.xai.compute_ms) || 0, '.0f') + ' ms'"},
        {"name": "xFoot", "update": "cwA - 28 >= length(xFootL) * %s ? xFootL : (cwA - 28 >= length(xFootS) * %s ? xFootS : xFootT)" % (MW * 10, MW * 10)},
        {"name": "rowY0", "update": "metaLine ? 74 : 62"},
        {"name": "rowH", "update": "clamp((H - rowY0 - 24) / 4, 22, 46)"},
        {"name": "nConf", "update": cnt % (("tg",) * 2 + ("DOS_CONFIRMED",) + ("tg",) * 2 + ("DOS_CONFIRMED",))},
        {"name": "nBlk", "update": cnt % (("tg",) * 2 + ("AUTO_BLOCK",) + ("tg",) * 2 + ("AUTO_BLOCK",))},
        {"name": "nCamp", "update": cnt % (("rid",) * 2 + ("100127",) + ("rid",) * 2 + ("100127",))},
        {"name": "nRep", "update": cnt % (("rid",) * 2 + ("100126",) + ("rid",) * 2 + ("100126",))},
        {"name": "nReset", "update": cnt % (("rid",) * 2 + ("100122",) + ("rid",) * 2 + ("100122",))},
        {"name": "nHeld", "update": cnt % (("rid",) * 2 + ("100121",) + ("rid",) * 2 + ("100121",))},
        {"name": "techH", "update": "max(30, (H - 42 - 26) / 3)"},
        {"name": "A", "update": "length(data('ab')) ? data('ab')[0]._source.data : null"},
        {"name": "ladArr", "update": "split(A && A.block_ladder ? A.block_ladder : '60,600,3600', ',')"},
        {"name": "nLad", "update": "min(6, length(ladArr))"},
        {"name": "strike", "update": "A ? toNumber(A.offender_strike) || 0 : 0"},
        {"name": "lvl", "update": "strike > 0 ? min(strike, nLad) - 1 : -1"},
        {"name": "winH", "update": "format(A ? toNumber(A.offender_window_hours) || 24 : 24, '.0f')"},
        {"name": "ladW", "update": "floor(width * (width < 600 ? 0.64 : 0.6))"},
        {"name": "segW", "update": "max(10, (ladW - 14 - (nLad - 1) * 22) / max(1, nLad))"},
        {"name": "iNarrow", "update": "width - ladW - 36 < 190"},
        {"name": "infoX", "update": "ladW + 22"},
        {"name": "infoW", "update": "max(40, width - infoX - 14)"},
    ]

    def card(name, x, w, marks, y="top", h="H"):
        return {"type": "group", "name": "card_" + name, "encode": {"update": {
            "x": {"signal": x}, "y": {"signal": y}, "width": {"signal": w}, "height": {"signal": h},
            "fill": v(CARD), "stroke": v(LINE), "strokeWidth": v(1), "cornerRadius": v(8)}}, "marks": marks}

    # --- A: alasan deteksi (XAI)
    fy = "rowY0 + (datum.rank - 1) * rowH"
    a = [
        T(14, 22, "cwA >= 300 ? 'ALASAN DETEKSI · XAI (SHAP, RF + XGB)' : 'ALASAN DETEKSI · XAI'", 10.5, INK2, 600, limit="=cwA - 28"),
        dot(19, 42, "=xCol", 36),
        T(29, 46, "xHead", 12, "=xCol", 700, limit="=X && !metaLine ? cwA - 43 - %s - 12 : cwA - 43" % mono_w("length(xMeta)", 10), name="x_head"),
        T("=metaLine ? 14 : cwA - 14", "=metaLine ? 61 : 46", "xMeta", 10, INK2, 400, align="=metaLine ? 'left' : 'right'", font=MONO,
          limit="=metaLine ? cwA - 28 : cwA * 0.5"),
        T(14, "=rowY0 + rowH * 2", "X && !XF ? 'penjelasan XAI tidak tersedia untuk insiden ini' : ''", 11, INK3, 400, limit="=cwA - 28"),
        {"type": "text", "from": {"data": "feat"}, "encode": {"update": {
            "x": v(14), "y": {"signal": fy + " + 12"}, "text": {"field": "lab"}, "fill": {"signal": "XF ? '%s' : '%s'" % (INK, INK3)},
            "fontSize": v(11), "fontWeight": v(500), "font": v(SANS), "limit": v(78)}}},
        {"type": "text", "from": {"data": "feat"}, "encode": {"update": {
            "x": v(96), "y": {"signal": fy + " + 12"},
            "text": {"signal": "XF ? datum.val + (datum.base ? (cwA - 150 >= length(datum.val + datum.base) * 6.2 + 20 ? '  (' + datum.base + ')' : (isValid(datum.o.ratio) ? '  ×' + format(toNumber(datum.o.ratio), toNumber(datum.o.ratio) >= 10 ? '.0f' : '.1f') : '')) : '') : ''"},
            "fill": {"signal": "datum.dos ? '%s' : '%s'" % (DATA, INK2)}, "fontSize": v(10), "font": v(MONO),
            "limit": {"signal": "max(0, cwA - 96 - 14 - 40)"}}}},
        {"type": "text", "from": {"data": "feat"}, "encode": {"update": {
            "x": {"signal": "cwA - 14"}, "y": {"signal": fy + " + 12"}, "align": v("right"), "text": {"field": "pct"},
            "fill": {"signal": "datum.dos ? '%s' : '%s'" % (INK, INK2)}, "fontSize": v(11), "fontWeight": v(600), "font": v(MONO)}}},
        {"type": "rect", "from": {"data": "feat"}, "encode": {"update": {
            "x": v(14), "y": {"signal": fy + " + 18"}, "width": {"signal": "cwA - 28"}, "height": v(5),
            "fill": v(OFF), "cornerRadius": v(1)}}},
        {"type": "rect", "from": {"data": "feat"}, "encode": {"update": {
            "x": v(14), "y": {"signal": fy + " + 18"}, "width": {"signal": "max(0, (cwA - 28) * datum.share)"}, "height": v(5),
            "fill": {"signal": "datum.dos ? '%s' : '%s'" % (CRIT, MUTE)}, "cornerRadius": v(1),
            "tooltip": {"signal": "XF ? {'Fitur': datum.f, 'Nilai': datum.val, 'Pembanding normal': datum.base || '-', 'Porsi |SHAP|': datum.pct, 'Arah': datum.dos ? 'mendorong ke DoS' : 'mendorong ke normal', 'SHAP RF': datum.o.shap_rf, 'SHAP XGB (log-odds)': datum.o.shap_xgb} : null"}}}},
        T(14, "=H - 11", "xFoot", 10, INK2, 400, font=MONO, limit="=cwA - 28",
          tooltip="XF ? {'Cara membaca': 'merah = fitur mendorong ke DoS, abu = ke normal, % = porsi kontribusi |SHAP|'} : null"),
    ]
    # --- B: MITRE ATT&CK + D3FEND
    ty = "44 + datum.i * techH"
    b = [
        T(14, 22, "'MITRE ATT&CK · D3FEND'", 10.5, INK2, 600, limit="=cwB - 28"),
        {"type": "rect", "from": {"data": "techs"}, "encode": {"update": {
            "x": v(14), "y": {"signal": ty + " - 12"}, "width": v(2), "height": {"signal": "techH - 10"},
            "fill": {"signal": "datum.n > 0 ? (datum.k == 'd3f' ? '%s' : '%s') : '%s'" % (BLOCK, CRIT, LINE)}}}},
        {"type": "text", "from": {"data": "techs"}, "encode": {"update": {
            "x": v(24), "y": {"signal": ty + " + 1"}, "text": {"field": "id"}, "fill": v(INK), "fontSize": v(12),
            "fontWeight": v(600), "font": v(MONO)}}},
        {"type": "text", "from": {"data": "techs"}, "encode": {"update": {
            "x": {"signal": "mNarrow ? 24 : 24 + %s + 8" % mono_w("length(datum.id)", 12)}, "y": {"signal": ty + " + (mNarrow ? 16 : 1)"},
            "text": {"field": "name"}, "fill": {"signal": "mNarrow ? '%s' : '%s'" % (INK2, INK)}, "fontSize": v(11), "font": v(SANS),
            "limit": {"signal": "mNarrow ? cwB - 24 - 14 - 54 : max(0, cwB - 24 - %s - 8 - 14 - %s - 8)" % (mono_w("length(datum.id)", 12), mono_w("length(datum.n + '')", 16))},
            "tooltip": {"signal": "{'Teknik': datum.id + ' ' + datum.name, 'Kerangka': datum.sub}"}}}},
        {"type": "text", "from": {"data": "techs"}, "encode": {"update": {
            "x": v(24), "y": {"signal": ty + " + 16"},
            "text": {"signal": "mNarrow ? '' : (cwB - 84 >= length(datum.sub) * %s ? datum.sub : datum.sub2)" % (MW * 9.5)}, "fill": v(INK3), "fontSize": v(9.5),
            "font": v(MONO), "limit": {"signal": "max(0, cwB - 24 - 14 - 46)"}}}},
        {"type": "text", "from": {"data": "techs"}, "encode": {"update": {
            "x": {"signal": "cwB - 14"}, "y": {"signal": ty + " + 3"}, "align": v("right"), "text": {"signal": "datum.n + ''"},
            "fill": {"signal": "datum.n > 0 ? '%s' : '%s'" % (INK, INK3)}, "fontSize": v(16), "fontWeight": v(600)}}},
        {"type": "text", "from": {"data": "techs"}, "encode": {"update": {
            "x": {"signal": "cwB - 14"}, "y": {"signal": ty + " + 16"}, "align": v("right"), "text": {"field": "unit"},
            "fill": v(INK3), "fontSize": v(9.5), "font": v(MONO)}}},
        dot(19, "=H - 15", "=nCamp > 0 ? '%s' : '%s'" % (CRIT, LINE), 30),
        T(28, "=H - 11", "(cwB >= 300 ? 'kampanye berulang (≥3 DoS/jam): ' : 'kampanye (≥3 DoS/jam): ') + nCamp", 10, "=nCamp > 0 ? '%s' : '%s'" % (INK, INK2), 400,
          font=MONO, limit="=cwB - 42"),
    ]
    # --- C: pelaku berulang + tangga durasi blokir (selebar panel)
    lx = "14 + datum.data * (segW + 22)"
    ladder_sub = ("datum.data == 0 ? 'pertama kali' : (datum.data == 1 ? 'ulang < ' + winH + ' jam' : "
                  "(datum.data == nLad - 1 ? 'ulang lagi dst.' : 'ulang ke-' + (datum.data + 1)))")
    c = [
        T(14, 22, "'PELAKU BERULANG · TANGGA DURASI BLOKIR'", 10.5, INK2, 600, limit="=ladW - 28"),
        {"type": "rect", "from": {"data": "lad"}, "encode": {"update": {
            "x": {"signal": lx}, "y": v(34), "width": {"signal": "segW"}, "height": {"signal": "hC - 46"},
            "cornerRadius": v(6),
            "fill": {"signal": "datum.data == lvl ? '%s' : '%s'" % (BLOCK_BG, CARD2)},
            "stroke": {"signal": "datum.data == lvl ? '%s' : (datum.data < lvl ? '%s' : '%s')" % (BLOCK, BLOCK_DIM, LINE)},
            "strokeWidth": {"signal": "datum.data == lvl ? 1.5 : 1"},
            "tooltip": {"signal": "{'Tingkat': 'pelanggaran ke-' + (datum.data + 1) + (datum.data == nLad - 1 ? ' dst.' : ''), 'Durasi blokir': datum.txt}"}}}},
        {"type": "text", "from": {"data": "lad"}, "encode": {"update": {
            "x": {"signal": lx + " + 10"}, "y": v(49), "text": {"signal": "'KE-' + (datum.data + 1)"},
            "fill": {"signal": "datum.data == lvl ? '%s' : '%s'" % (BLOCK_HI, INK3)}, "fontSize": v(10), "font": v(MONO),
            "fontWeight": v(600)}}},
        {"type": "text", "from": {"data": "lad"}, "encode": {"update": {
            "x": {"signal": lx + " + 10"}, "y": {"signal": "min(70, hC - 30)"}, "text": {"field": "txt"},
            "fill": v(INK), "fontSize": v(16), "font": v(MONO), "fontWeight": v(600), "limit": {"signal": "max(0, segW - 16)"}}}},
        {"type": "text", "from": {"data": "lad"}, "encode": {"update": {
            "x": {"signal": lx + " + 10"}, "y": {"signal": "hC - 19"}, "text": {"signal": ladder_sub},
            "fill": v(INK2), "fontSize": {"signal": "segW < 110 ? 10 : 10.5"}, "font": v(SANS), "limit": {"signal": "max(0, segW - 14)"},
            "opacity": {"signal": "hC - 46 >= 54 ? 1 : 0"}}}},
        {"type": "text", "from": {"data": "lad"}, "encode": {"update": {
            "x": {"signal": lx + " + segW + 11"}, "y": {"signal": "34 + (hC - 46) / 2 + 4"}, "align": v("center"),
            "text": {"signal": "datum.data < nLad - 1 ? '→' : ''"}, "fill": v(INK3), "fontSize": v(13), "font": v(SANS)}}},
        R("=ladW + 8", 14, 1, "=hC - 28", LINE),
        T("=infoX", 30, "A ? 'IP ' + (A.src_ip || '?') : 'belum ada Auto Block'", 12, "=A ? '%s' : '%s'" % (INK, INK3), 500,
          font=MONO, limit="=infoW"),
        T("=infoX", 47, "A ? (iNarrow ? 'ke-' : 'pelanggaran ke-') + strike + ' dalam ' + winH + ' jam' : 'tangga bawaan'", 10.5,
          "=strike > 1 ? '%s' : '%s'" % (SERI, INK2), 400, font=MONO, limit="=infoW"),
        T("=infoX", 63, "A ? (iNarrow ? '' : 'blokir ') + %s + (A.next_block_seconds ? (iNarrow ? ' → ' : ' → berikutnya ') + %s : '') : ''" % (
            dur("A.block_duration_seconds"), dur("A.next_block_seconds")), 10.5, INK2, 400, font=MONO, limit="=infoW"),
        T("=infoX", "=hC - 12", "iNarrow ? 'naik ' + nRep + ' · reset ' + nReset : 'naik ' + nRep + ' · reset ' + nReset + ' · ditahan ' + nHeld", 10.5,
          "=nRep > 0 ? '%s' : '%s'" % (SERI, INK3), 400, font=MONO, limit="=infoW",
          tooltip="{'Blokir dinaikkan (rule 100126)': nRep, 'Reset operator (100122)': nReset, 'DoS ditahan gerbang trafik (100121)': nHeld, 'Kampanye berulang (100127)': nCamp}"),
    ]
    s["marks"] = [
        T(0, 14, "'ANALISIS ANCAMAN'", 13, INK, 700, name="title", limit="=width * 0.5"),
        T("=width", 14, "X ? 'insiden terakhir ' + timeFormat(X.t, '%H:%M') + (XD.case_id ? ' · #' + slice(XD.case_id, -6) : '') : 'rentang dashboard'",
          10.5, INK3, 400, align="right", font=MONO, limit="=width * 0.48"),
        card("a", "0", "cwA", a), card("b", "xB", "cwB", b), card("c", "0", "cwC", c, y="yC", h="hC"),
    ]
    return s


# ======================================================================
# 8) Laporan & Log: tombol masuk (bar di atas dashboard v3 + panel besar)
# ======================================================================
PI_REPORTS_URL = os.environ.get("GARDA_PI_REPORTS_URL", "http://100.67.145.12:5080/")
# Halaman unduh di DALAM Wazuh (plugin wazuh/plugin/gardaReports): alamat relatif,
# jadi jalan di https://localhost:8443 maupun https://100.95.135.96.
WZ_REPORTS_URL = "/api/garda-reports/"
DISCOVER = "/app/data-explorer/discover#/view/"
REPORTS_DASH = "/app/dashboards#/view/garda-reports-dashboard"
REPORTING = "/app/reports-dashboards#/"


def _buttons(name, items, x0, y, h, gap, w_expr, primary_first=True, sub=True, cols=None, arrow="↓"):
    """Deretan tombol ber-link. items: (label, sub, href). Lebar dibagi rata."""
    n = cols or len(items)
    vals = [{"i": i, "c": i % n, "r": i // n, "label": a, "sub": b, "href": c} for i, (a, b, c) in enumerate(items)]
    bw = "((%s) - %d * %s) / %d" % (w_expr, n - 1, gap, n)
    bx = "%s + datum.c * (%s + %s)" % (x0, bw, gap)
    by = "%s + datum.r * %s" % (y, h + gap)
    prim = "datum.i == 0" if primary_first else "false"
    fill = "%s ? '%s' : (hov == datum.i ? '#16243a' : '%s')" % (prim, ACC, CARD)
    ink = "%s ? '#06131c' : '%s'" % (prim, INK)
    ink2 = "%s ? '#0b2a40' : '%s'" % (prim, INK3)
    btn = {"type": "rect", "name": name, "from": {"data": name + "_d"}, "encode": {"update": {
        "x": {"signal": bx}, "y": {"signal": by}, "width": {"signal": bw}, "height": v(h),
        "fill": {"signal": fill}, "stroke": {"signal": "%s ? '%s' : (hov == datum.i ? '%s' : '%s')" % (prim, ACC, ACC2, LINE)},
        "strokeWidth": v(1), "cornerRadius": v(6), "cursor": v("pointer"),
        "href": {"field": "href"}, "tooltip": {"signal": "datum.label + ' → ' + datum.href"}}}}
    ty = "%s + %s" % (by, h / 2 - 2 if not sub else h / 2 - 5)
    lab = {"type": "text", "from": {"data": name + "_d"}, "interactive": False, "encode": {"update": {
        "x": {"signal": bx + " + 12"}, "y": {"signal": ty}, "baseline": v("middle"), "text": {"field": "label"},
        "fontSize": v(12.5), "fontWeight": v(650), "fill": {"signal": ink}, "font": v(SANS),
        "limit": {"signal": bw + " - 30"}}}}
    arrow = {"type": "text", "from": {"data": name + "_d"}, "interactive": False, "encode": {"update": {
        "x": {"signal": bx + " + " + bw + " - 12"}, "y": {"signal": ty}, "align": v("right"), "baseline": v("middle"),
        "text": v(arrow), "fontSize": v(13), "fill": {"signal": ink}, "font": v(MONO)}}}
    marks = [btn, lab, arrow]
    if sub:
        marks.append({"type": "text", "from": {"data": name + "_d"}, "interactive": False, "encode": {"update": {
            "x": {"signal": bx + " + 12"}, "y": {"signal": "%s + %s" % (by, h / 2 + 10)}, "baseline": v("middle"), "text": {"field": "sub"},
            "fontSize": v(10.5), "fill": {"signal": ink2}, "font": v(MONO), "limit": {"signal": bw + " - 20"}}}})
    data = {"name": name + "_d", "values": vals}
    sig = {"name": "hov", "value": -1, "on": [
        {"events": "@%s:mouseover" % name, "update": "datum.i"},
        {"events": "@%s:mouseout" % name, "update": "-1"}]}
    return data, sig, marks


PI_TEMPLATES = [
    ("Buka halaman unduh", "semua pilihan · jam Pi", PI_REPORTS_URL),
    ("Laporan shift", "8 jam · handover", PI_REPORTS_URL + "?tpl=shift"),
    ("Laporan harian", "24 jam", PI_REPORTS_URL + "?tpl=harian"),
    ("Laporan mingguan", "7 hari · per hari", PI_REPORTS_URL + "?tpl=mingguan"),
    ("Laporan bulanan", "30 hari · per minggu", PI_REPORTS_URL + "?tpl=bulanan"),
    ("Paket data riset", "telemetri mentah + dataset", PI_REPORTS_URL + "?tpl=riset"),
]
WAZUH_SEARCHES = [
    ("Insiden & IPS", "CSV · Discover", DISCOVER + "garda-export-insiden"),
    ("Deteksi IDS", "CSV · Discover", DISCOVER + "garda-export-deteksi"),
    ("Notifikasi SOC", "CSV · Discover", DISCOVER + "garda-export-notifikasi"),
    ("Aksi operator", "CSV · Discover", DISCOVER + "garda-export-operator"),
    ("Eksperimen", "CSV · Discover", DISCOVER + "garda-export-eksperimen"),
    ("Sistem", "CSV · Discover", DISCOVER + "garda-export-sistem"),
    ("Telemetri", "maks 10.000 baris", DISCOVER + "garda-export-telemetri"),
    ("Alert kritis", "level >= 10", DISCOVER + "garda-export-kritis"),
]


def spec_launcher():
    """Panel utama dashboard Laporan & Log."""
    s = base("GARDA-IoT · Laporan & Log")
    d1, sig1, m1 = _buttons("pi", PI_TEMPLATES, "0", 52, 50, 10, "width")
    d2, sig2, m2 = _buttons("wz", WAZUH_SEARCHES + [("Laporan terjadwal", "Reporting · jadwal CSV", REPORTING)],
                            "0", 168, 44, 8, "width", primary_first=False, cols=5, arrow="→")
    sig2["name"] = "hov2"
    for m in m2:
        u = m["encode"]["update"]
        for k in ("fill", "stroke"):
            if k in u and "signal" in u[k]:
                u[k]["signal"] = u[k]["signal"].replace("hov ==", "hov2 ==")
    s["signals"] = [sig1, sig2]
    s["data"] = [d1, d2]
    s["marks"] = (header("Laporan & Log",
                         "'periode SOC: 1·3·6 jam · shift 8·12 jam · harian · 7·14 hari · 30 hari'",
                         "'Dari Raspberry Pi: CSV + JSONL + laporan HTML siap cetak, SHA256SUMS, waktu = jam Pi (lengkap, tanpa batas baris)'")
                  + m1
                  + [T(0, 140, "'DARI WAZUH'", 10, ACC, 700, font=MONO),
                     T(84, 140, "'saved search per kategori → Discover → Reporting → Download CSV. Kolom pertama data.timestamp = jam Pi.'",
                       10, INK3, 400, font=MONO, limit="=width - 84")]
                  + m2)
    return s




# Markdown, bukan Vega: OSD Wazuh menolak href di Vega ("External URLs are not
# enabled") kecuali vis_type_vega.enableExternalUrls dinyalakan. Panel Markdown
# selalu bisa diklik tanpa mengubah konfigurasi dashboard.
def md_vis(id_, title, text, font=12, new_tab=False):
    return {"id": id_, "type": "visualization", "attributes": {
        "title": title,
        "visState": json.dumps({"title": title, "type": "markdown", "aggs": [],
                                "params": {"markdown": text, "openLinksInNewTab": new_tab, "fontSize": font}},
                               ensure_ascii=False),
        "uiStateJSON": "{}", "description": "", "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": [], "migrationVersion": {"visualization": "7.10.0"}}


def md_launcher():
    pi = "\n".join("| **[%s](%s)** | %s |" % (a, c.replace(PI_REPORTS_URL, WZ_REPORTS_URL), b)
                   for a, b, c in PI_TEMPLATES)
    wz = "\n".join("| **[%s](%s)** | %s |" % (a, c, b) for a, b, c in WAZUH_SEARCHES)
    return """### ⬇ Unduh dari Raspberry Pi — lengkap, waktu = jam Pi
CSV + JSONL asli + laporan HTML siap cetak ke PDF + SHA256SUMS. Periode SOC 1·3·6 jam, shift 8·12 jam,
harian, 7·14 hari, 30 hari; bisa dipecah per jam/shift/hari/minggu. Terbuka di Wazuh ini juga.

| Template | Isi |
|---|---|
%s

### Dari Wazuh — CSV per kategori
Klik kategori → Discover terbuka → menu **Reporting** (kanan atas) → **Download CSV**. Maks 10.000 baris;
kolom pertama `data.timestamp` = jam Pi (jam VM Wazuh pernah salah).
Laporan otomatis harian: **[Reporting → Create](%s)** → sumber *Saved search* → jadwal *Daily*.

| Kategori | Catatan |
|---|---|
%s
""" % (pi, REPORTING, wz)


# ======================================================================
# 7) Header Kokpit: judul + tombol "Unduh laporan" (TSVB Markdown)
#    Vega di OSD tidak boleh membuka URL (enableExternalUrls mati) dan vis
#    Markdown biasa tidak bisa diberi CSS; TSVB Markdown bisa (markdown_css
#    di-scope ke #markdown-<id>), jadi tombol ini tautan biasa yang bergaya.
# ======================================================================
HDR_ID = "garda-kokpit-header"          # params.id TSVB -> selektor #markdown-<id>
HDR_SERIES = "garda-kokpit-header-s1"
HDR_METRIC = "garda-kokpit-header-m1"


def _svg_uri(body, stroke, sw=2):
    svg = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%s' stroke-width='%s' "
           "stroke-linecap='round' stroke-linejoin='round'>%s</svg>" % (stroke, sw, body))
    return "data:image/svg+xml," + _q(svg, safe="/:=' ")


ICON_SHIELD = '<path d="M12 3l7 3v6c0 4.2-3 7.6-7 9-4-1.4-7-4.8-7-9V6z"/><path d="M9 12l2 2 4-4"/>'.replace('"', "'")
ICON_DOWNLOAD = '<path d="M12 4v11"/><path d="M7 10l5 5 5-5"/><path d="M5 20h14"/>'.replace('"', "'")


HDR_QUICK = [("Shift", "shift", "Laporan shift 8 jam"), ("Harian", "harian", "Laporan harian 24 jam"),
             ("Mingguan", "mingguan", "Laporan 7 hari"), ("Bulanan", "bulanan", "Laporan 30 hari")]


def header_markdown():
    return ("**GARDA-IoT** · Pusat Kendali SOC\n\n"
            "Edge IDS/IPS · ESP32 → Raspberry Pi 5 · near real-time, refresh 5 s\n\n"
            "%s [Unduh laporan](%s \"Pilih periode dan unduh paket laporan + log\")\n" % (
                " ".join('[%s](%s?tpl=%s "%s")' % (a, WZ_REPORTS_URL, k, t) for a, k, t in HDR_QUICK), WZ_REPORTS_URL))


def header_rules():
    """Aturan CSS (tanpa prefiks). Dipakai untuk markdown_less (editor TSVB
    membungkusnya dengan #markdown-<id> { ... }) dan untuk markdown_css."""
    b = ".osdMarkdown__body"
    return [
        (b, "display:grid;grid-template-columns:44px minmax(0,1fr) auto;grid-template-rows:auto auto;column-gap:14px;"
            "row-gap:3px;align-items:center;margin:0;padding:2px 4px;font-family:%s;color:%s" % (SANS.replace("Inter UI", '"Inter UI"').replace("Segoe UI", '"Segoe UI"'), INK2)),
        (b + "::before", "content:'';grid-column:1;grid-row:1 / span 2;width:44px;height:44px;border-radius:11px;"
                         "background:rgba(124,196,250,0.14) url(\"%s\") center / 24px 24px no-repeat" % _svg_uri(ICON_SHIELD, ACC, 1.8)),
        (b + " p", "margin:0 !important;line-height:1.25;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis"),
        (b + " p:nth-of-type(1)", "grid-column:2;grid-row:1;align-self:end;font-size:20px;font-weight:400;color:%s;letter-spacing:-0.01em" % INK2),
        (b + " p:nth-of-type(1) strong", "font-weight:700;color:%s" % INK),
        (b + " p:nth-of-type(2)", "grid-column:2;grid-row:2;align-self:start;font-size:12.5px;color:%s" % INK2),
        (b + " p:nth-of-type(3)", "grid-column:3;grid-row:1 / span 2;overflow:visible;display:flex;align-items:center;gap:8px"),
        (b + " a", "display:inline-flex;align-items:center;height:34px;padding:0 13px;border-radius:8px;background:transparent;"
                   "color:%s !important;font-size:12.5px;font-weight:500;text-decoration:none !important;white-space:nowrap;"
                   "box-shadow:inset 0 0 0 1px %s;transition:box-shadow .15s ease,color .15s ease" % (INK2, "#2f4560")),
        (b + " a:hover", "color:%s !important;box-shadow:inset 0 0 0 1px %s;text-decoration:none !important" % (INK, ACC)),
        (b + " a:last-child", "display:inline-flex;align-items:center;gap:10px;height:42px;padding:0 20px 0 16px;border-radius:9px;margin-left:6px;"
                   "background:%s;color:#06121f !important;font-size:14.5px;font-weight:600;text-decoration:none !important;"
                   "white-space:nowrap;box-shadow:0 0 0 1px rgba(124,196,250,0.35),0 6px 18px rgba(62,143,216,0.28);"
                   "transition:background-color .15s ease" % ACC),
        (b + " a:last-child::before", "content:'';flex:none;width:18px;height:18px;background:url(\"%s\") center / 18px 18px no-repeat"
                           % _svg_uri(ICON_DOWNLOAD, "#06121f", 2.2)),
        (b + " a:last-child:hover", "background:%s;color:#06121f !important;text-decoration:none !important" % DATA),
        (b + " a:focus-visible", "outline:2px solid %s;outline-offset:3px" % INK),
    ]


def header_css(scope):
    return "\n".join("%s %s{%s}" % (scope, sel, body) for sel, body in header_rules())


def header_less():
    return "\n".join("%s{%s}" % (sel, body) for sel, body in header_rules())


def tsvb_header(id_, title):
    params = {
        "id": HDR_ID, "type": "markdown",
        "series": [{"id": HDR_SERIES, "color": ACC, "split_mode": "everything", "metrics": [{"id": HDR_METRIC, "type": "count"}],
                    "separate_axis": 0, "axis_position": "right", "formatter": "number", "chart_type": "line", "line_width": 1,
                    "point_size": 1, "fill": 0.5, "stacked": "none", "var_name": "event"}],
        "time_field": "timestamp", "index_pattern": INDEX, "interval": "auto", "axis_position": "left",
        "axis_formatter": "number", "axis_scale": "normal", "show_legend": 0, "show_grid": 1,
        "default_index_pattern": INDEX, "default_timefield": "timestamp", "isModelInvalid": False,
        "drop_last_bucket": 0, "tooltip_mode": "show_all",
        "background_color": BG, "background_color_rules": [],
        "markdown": header_markdown(), "markdown_less": header_less(), "markdown_css": header_css("#markdown-" + HDR_ID),
        "markdown_vertical_align": "middle", "markdown_scrollbars": 0, "markdown_openLinksInNewTab": 0,
    }
    return {"id": id_, "type": "visualization", "attributes": {
        "title": title,
        "visState": json.dumps({"title": title, "type": "metrics", "aggs": [], "params": params}, ensure_ascii=False),
        "uiStateJSON": "{}", "description": "Header dashboard Kokpit + tombol Unduh laporan (TSVB Markdown)", "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": [], "migrationVersion": {"visualization": "7.10.0"}}


def header_preview_html(width=1408, height=60):
    """Pratinjau lokal: HTML yang sama dengan keluaran markdown-it di TSVB (html:false)."""
    md_html = ('<p><strong>GARDA-IoT</strong> · Pusat Kendali SOC</p>\n'
               '<p>Edge IDS/IPS · ESP32 → Raspberry Pi 5 · near real-time, refresh 5 s</p>\n'
               '<p>%s <a href="%s" title="Pilih periode dan unduh paket laporan + log">Unduh laporan</a></p>\n' % (
                   " ".join('<a href="%s?tpl=%s" title="%s">%s</a>' % (WZ_REPORTS_URL, k, t, a) for a, k, t in HDR_QUICK), WZ_REPORTS_URL))
    return ("<!doctype html><html><head><meta charset='utf-8'><style>%%FONTFACE%%"
            "html,body{margin:0;background:#1d1e24}"
            ".tvbMarkdown{width:%dpx;height:%dpx;background:%s;display:flex;align-items:center;padding:8px;box-sizing:content-box}"
            ".tvbMarkdown__content{width:100%%}</style><style>%s</style></head><body>"
            "<div class='tvbMarkdown'><div class='tvbMarkdown__content'><div id='markdown-%s'>"
            "<div class='osdMarkdown__body'>%s</div></div></div></div></body></html>"
            % (width, height, BG, header_css("#markdown-" + HDR_ID), HDR_ID, md_html))


# ======================================================================
# saved objects
# ======================================================================
def vis(id_, title, spec):
    return {"id": id_, "type": "visualization", "attributes": {
        "title": title,
        "visState": json.dumps({"title": title, "type": "vega", "aggs": [],
                                "params": {"spec": json.dumps(spec, indent=1, ensure_ascii=False)}}, ensure_ascii=False),
        "uiStateJSON": "{}", "description": "", "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": [], "migrationVersion": {"visualization": "7.10.0"}}


def search(id_, title, query, columns):
    return {"id": id_, "type": "search", "attributes": {
        "title": title, "description": "", "hits": 0, "columns": columns, "sort": [["timestamp", "desc"]], "version": 1,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
            "query": {"query": query, "language": "kuery"}, "filter": [],
            "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}},
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": "garda-alerts"}],
        "migrationVersion": {"search": "7.9.3"}}


def dashboard(panels, id_="garda-soc-dashboard", title="GARDA-IoT · SOC near real-time",
              desc="Status, telemetri, timeline insiden, statistik dan log GARDA-IoT (near real-time, refresh 5 s).",
              time_from="now-15m", refresh=5000):
    pj, refs = [], []
    for i, (ptype, pid, x, y, w, h) in enumerate(panels, 1):
        pj.append({"version": "2.19.0", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)}, "panelIndex": str(i),
                   "embeddableConfig": {"hidePanelTitles": ptype == "visualization"}, "panelRefName": "panel_%d" % i})
        refs.append({"name": "panel_%d" % i, "type": ptype, "id": pid})
    return {"id": id_, "type": "dashboard", "attributes": {
        "title": title, "description": desc,
        "panelsJSON": json.dumps(pj), "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "version": 1, "hits": 0, "timeRestore": True, "timeTo": "now", "timeFrom": time_from,
        "refreshInterval": {"pause": refresh == 0, "value": refresh},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": refs, "migrationVersion": {"dashboard": "7.9.3"}}


LAYOUT = [  # (spec name, vis id, title, x, y, w, h) · grid 48 kolom, 1 baris = 20 px + 8 px margin
    ("header", "garda-tsvb-header", "GARDA · Header Kokpit + Unduh laporan", 0, 0, 48, 3),
    ("status", "garda-vega-status", "GARDA · Status langsung", 0, 3, 48, 10),
    ("telemetry", "garda-vega-telemetry", "GARDA · Telemetri near real-time", 0, 13, 48, 17),
    ("timeline", "garda-vega-timeline", "GARDA · Linimasa insiden", 0, 30, 48, 12),
    ("counts", "garda-vega-counts", "GARDA · Statistik insiden + respons", 0, 42, 25, 14),
    ("threat", "garda-vega-threat", "GARDA · Analisis ancaman (XAI + MITRE ATT&CK)", 25, 42, 23, 14),
    ("incidents", "garda-vega-incidents", "GARDA · Log insiden (tabel)", 0, 56, 48, 12),
    ("rawtable", "garda-vega-rawtable", "GARDA · Telemetri mentah (tabel)", 0, 68, 48, 13),
]
INCIDENT_QUERY = ("rule.groups:garda_iot and data.event_name:* and not rule.id:100151 and "
                  "not data.event_name:(STATE_TRANSITION or ANOMALY_DETECTED or ANOMALY_CLEARED)")


def export_searches():
    """Saved search garda-export-* (sumber: ../reports/build_export_searches.py)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports"))
    import build_export_searches as bes
    return [bes.obj(*x) for x in bes.SEARCHES]


def build():
    specs = {"status": spec_status(), "telemetry": spec_telemetry(), "timeline": spec_timeline(),
             "counts": spec_counts(), "threat": spec_threat(), "incidents": spec_incidents(), "rawtable": spec_rawtable(),
             "launcher": spec_launcher()}   # launcher: Vega hanya pratinjau
    specs = {k: rooted(v_) for k, v_ in specs.items()}
    objs = [tsvb_header(vid, title) if name == "header" else vis(vid, title, specs[name])
            for name, vid, title, *_ in LAYOUT]
    objs += [
        search("garda-search-incidents", "GARDA · Log insiden", INCIDENT_QUERY,
               ["data.event_name", "data.case_id", "data.src_ip", "data.target_ip", "rule.level", "rule.description"]),
        search("garda-search-telemetry", "GARDA · Telemetri mentah", "rule.id:100151",
               ["data.final_state", "data.interval_ms", "data.rtt_ms", "data.jitter_ms", "data.packet_rate_pps",
                "data.rf_prediction", "data.xgb_prediction", "data.attack_counter", "data.ips_action", "data.src_ip"]),
        dashboard([("visualization", vid, x, y, w, h) for _, vid, _, x, y, w, h in LAYOUT]),
        *export_searches(),
        md_vis("garda-md-launcher", "GARDA · Laporan & Log", md_launcher(), 13),
        dashboard([("visualization", "garda-md-launcher", 0, 0, 48, 15),
                   ("search", "garda-export-insiden", 0, 15, 48, 14),
                   ("search", "garda-export-notifikasi", 0, 29, 24, 13),
                   ("search", "garda-export-operator", 24, 29, 24, 13),
                   ("search", "garda-export-kritis", 0, 42, 48, 13)],
                  id_="garda-reports-dashboard", title="GARDA-IoT · Laporan & Log",
                  desc="Unduh log dan laporan GARDA per kategori dan periode SOC (Pi + Wazuh).",
                  time_from="now-24h", refresh=0),
    ]
    return specs, objs


def main():
    os.makedirs(os.path.join(OUT, "specs"), exist_ok=True)
    specs, objs = build()
    for name, sp in specs.items():
        with open(os.path.join(OUT, "specs", name + ".json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(sp, f, indent=1, ensure_ascii=False)
            f.write("\n")
    with open(os.path.join(OUT, "garda_dashboard_v3.ndjson"), "w", encoding="utf-8", newline="\n") as f:
        for o in objs:
            f.write(json.dumps(o, ensure_ascii=False) + "\n")
    with open(os.path.join(OUT, "layout.json"), "w", encoding="utf-8") as f:
        json.dump({n: [w, h] for n, _, _, x, y, w, h in LAYOUT if n in specs}, f)
    with open(os.path.join(OUT, "header_preview.html"), "w", encoding="utf-8") as f:
        f.write(header_preview_html())
    print("ok:", ", ".join(specs), "+", len(objs), "saved objects ->", OUT)


if __name__ == "__main__":
    sys.exit(main())
