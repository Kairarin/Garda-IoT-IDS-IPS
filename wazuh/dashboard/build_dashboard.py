#!/usr/bin/env python3
"""
Membuat garda_dashboard.ndjson (saved objects Wazuh Dashboard / OpenSearch
Dashboards) untuk GARDA-IoT.

Jalankan:  python3 wazuh/dashboard/build_dashboard.py
Impor   :  Wazuh Dashboard -> Dashboards Management -> Saved objects -> Import
           (atau otomatis oleh deploy/install_wazuh.sh)

Isi dashboard "GARDA-IoT · SOC near real-time" (tema HUD gelap, refresh 5 detik, 15 menit):
  - Kartu status live (state IDS, aksi IPS, penyerang, trafik dibuang, RTT, counter)
  - Empat grafik telemetri: interval, RTT, jitter, packet rate
    (titik merah/oranye = sampel saat state serangan). Sengaja tanpa "facet":
    versi facet lama tampil kosong di Wazuh Dashboard.
  - Timeline insiden dan jumlah event keamanan
  - Catatan insiden (tanpa ANOMALY_*/STATE_TRANSITION) dan telemetri mentah (tabel)

Semua angka di Wazuh tersimpan sebagai teks (data.*), jadi grafik memakai
Vega dan mengubahnya ke angka di dalam spesifikasi (tanpa mengubah mapping
indeks Wazuh).
"""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = "wazuh-alerts-*"
PATTERN_ID = "garda-alerts"


def time_range(must):
    return {"bool": {"must": must + [{"range": {"timestamp": {"%timefilter%": True}}}]}}


def vega_vis(vid, title, spec, description=""):
    return {
        "id": vid,
        "type": "visualization",
        "attributes": {
            "title": title,
            "description": description,
            "visState": json.dumps({
                "title": title, "type": "vega", "aggs": [],
                "params": {"spec": json.dumps(spec, indent=2)},
            }),
            "uiStateJSON": "{}",
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
        },
        "references": [],
    }


# ── Tema "HUD" gelap untuk semua panel Vega ────────────────────────────────
BG = "#070b16"
GRID = "#16213a"
TEXT = "#8fa3c7"
CYAN = "#22d3ee"
RED = "#ff3b5c"
MONO = "JetBrains Mono, Consolas, Menlo, monospace"
FIT = {"type": "fit", "contains": "padding"}

THEME = {
    "background": BG,
    "view": {"stroke": None},
    "font": MONO,
    "axis": {"domainColor": GRID, "gridColor": GRID, "tickColor": GRID,
             "labelColor": TEXT, "labelFont": MONO, "labelFontSize": 10,
             "titleColor": TEXT, "titleFont": MONO},
    "legend": {"labelColor": TEXT, "titleColor": TEXT, "labelFont": MONO, "titleFont": MONO},
    "title": {"color": "#e6f1ff", "font": MONO, "fontSize": 12, "anchor": "start"},
    "text": {"font": MONO},
    # Saat belum ada data di rentang waktu, Vega memberi peringatan "Infinite
    # extent" yang tampil sebagai banner merah. Itu bukan error, jadi disembunyikan.
    "kibana": {"hideWarnings": True},
}

STATE_COLORS = {
    "domain": ["NORMAL", "SUSPICIOUS", "UNDER MONITORING", "CONFIRMED DOS ATTACK",
               "DOS ATTACK IN PROGRESS", "RECOVERY MONITORING", "ML NOT READY"],
    "range": ["#2dd4bf", "#facc15", "#fb923c", "#ff3b5c", "#e11d48", "#60a5fa", "#64748b"],
}
ATTACK_STATES = ["CONFIRMED DOS ATTACK", "DOS ATTACK IN PROGRESS"]


def es_hits(query_must, size, source, order="asc"):
    return {
        "url": {
            "index": INDEX,
            "body": {
                "size": size,
                "query": time_range(query_must),
                "sort": [{"timestamp": {"order": order}}],
                "_source": source,
            },
        },
        "format": {"property": "hits.hits"},
    }


# ── 1. Kartu status (HUD) ──────────────────────────────────────────────────
# Satu sampel telemetri terbaru -> 6 kartu. Warna nilai mengikuti tingkat bahaya.
CARD_EXPR = (
    "["
    "{k:'STATE IDS', v: d.final_state || '-', tone: indexof(['CONFIRMED DOS ATTACK','DOS ATTACK IN PROGRESS'], d.final_state) >= 0 ? 'bad' : (d.final_state == 'NORMAL' ? 'ok' : 'warn')},"
    "{k:'AKSI IPS', v: (d.ips_action || 'IDLE'), tone: d.block_active == 'true' ? 'bad' : 'ok'},"
    "{k:'PENYERANG', v: (d.src_ip && d.src_ip != 'unknown') ? d.src_ip : 'tidak ada', tone: (d.src_ip && d.src_ip != 'unknown') ? 'bad' : 'ok'},"
    "{k:'TRAFIK DIBUANG', v: format(toNumber(d.dropped_pps || 0), '.1f') + ' pps', tone: toNumber(d.dropped_pps || 0) > 0 ? 'bad' : 'ok'},"
    "{k:'RTT / JITTER', v: d.rtt_ms + ' / ' + d.jitter_ms + ' ms', tone: toNumber(d.rtt_ms) > 200 ? 'warn' : 'ok'},"
    "{k:'COUNTER IDS / IPS', v: d.attack_counter + '/' + d.attack_threshold + '  ' + d.ips_counter + '/' + d.ips_threshold, tone: toNumber(d.attack_counter) > 0 ? 'warn' : 'ok'},"
    "{k:'SAMPEL TERAKHIR', v: JAM, tone: 'ok'}"
    "]"
)
status_spec = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "autosize": FIT,
    "padding": {"left": 6, "right": 6, "top": 6, "bottom": 6},
    "config": THEME,
    "data": es_hits([{"term": {"rule.id": "100151"}}], 1, ["timestamp", "data"], order="desc"),
    "transform": [
        {"calculate": "datum._source.data", "as": "d"},
        {"calculate": "timeFormat(toDate(datum._source.timestamp), '%H:%M:%S')", "as": "jam"},
        {"calculate": CARD_EXPR.replace("d.", "datum.d.").replace("JAM", "datum.jam"), "as": "cards"},
        {"flatten": ["cards"]},
        {"calculate": "datum.cards.k", "as": "k"},
        {"calculate": "datum.cards.v", "as": "v"},
        {"calculate": "datum.cards.tone", "as": "tone"},
    ],
    "encoding": {"x": {"field": "k", "type": "nominal", "sort": None, "axis": None,
                       "scale": {"paddingInner": 0.08, "paddingOuter": 0.02}}},
    "layer": [
        {"mark": {"type": "rect", "cornerRadius": 6, "fill": "#0d1528", "strokeWidth": 1.5},
         "encoding": {"y": {"value": 0}, "y2": {"value": {"expr": "height"}},
                      "stroke": {"field": "tone", "type": "nominal", "legend": None,
                                 "scale": {"domain": ["ok", "warn", "bad"],
                                           "range": ["#155e75", "#a16207", RED]}}}},
        {"mark": {"type": "text", "align": "center", "fontSize": 11, "letterSpacing": 1.5,
                  "color": TEXT, "dy": -14},
         "encoding": {"y": {"value": {"expr": "height/2"}}, "text": {"field": "k"}}},
        {"mark": {"type": "text", "align": "center", "fontSize": 17, "fontWeight": "bold", "dy": 10,
                  "limit": {"expr": "width/7 - 16"}},
         "encoding": {"y": {"value": {"expr": "height/2"}}, "text": {"field": "v"},
                      "color": {"field": "tone", "type": "nominal", "legend": None,
                                "scale": {"domain": ["ok", "warn", "bad"],
                                          "range": [CYAN, "#facc15", RED]}}}},
    ],
}

# ── 2. Telemetri real-time: satu panel per metrik ──────────────────────────
TELEMETRY_SOURCE = ["timestamp", "data.interval_ms", "data.rtt_ms", "data.jitter_ms",
                    "data.packet_rate_pps", "data.final_state", "data.src_ip"]


def metric_spec(field, label, unit, color):
    return {
        "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
        "autosize": FIT,
        "padding": {"left": 4, "right": 10, "top": 8, "bottom": 4},
        "config": THEME,
        "title": {"text": label, "subtitle": unit, "subtitleColor": "#475569",
                  "subtitleFont": MONO, "subtitleFontSize": 10},
        "data": es_hits([{"term": {"rule.id": "100151"}}], 3000, TELEMETRY_SOURCE),
        "transform": [
            {"calculate": "toDate(datum._source.timestamp)", "as": "t"},
            {"calculate": f"toNumber(datum._source.data.{field})", "as": "v"},
            {"calculate": "datum._source.data.final_state || 'UNKNOWN'", "as": "state"},
            {"calculate": "datum._source.data.src_ip", "as": "src"},
            {"filter": "isValid(datum.v) && isFinite(datum.v)"},
        ],
        "encoding": {
            "x": {"field": "t", "type": "temporal", "title": None,
                  "axis": {"format": "%H:%M", "grid": False, "tickCount": 5, "labelOverlap": True}},
            "y": {"field": "v", "type": "quantitative", "title": None,
                  "axis": {"tickCount": 4, "grid": True}, "scale": {"zero": True}},
        },
        "layer": [
            {"mark": {"type": "area", "interpolate": "monotone", "line": False, "opacity": 0.9,
                      "color": {"gradient": "linear", "x1": 1, "y1": 1, "x2": 1, "y2": 0,
                                "stops": [{"offset": 0, "color": BG},
                                          {"offset": 1, "color": color + "55"}]}}},
            {"mark": {"type": "line", "interpolate": "monotone", "strokeWidth": 1.6, "color": color}},
            {"transform": [{"filter": {"field": "state", "oneOf": ATTACK_STATES + ["UNDER MONITORING"]}}],
             "mark": {"type": "circle", "size": 26, "opacity": 0.95},
             "encoding": {"color": {"field": "state", "type": "nominal", "legend": None,
                                    "scale": STATE_COLORS}}},
            {"mark": {"type": "rule", "color": "#334155", "strokeDash": [3, 3]},
             "params": [{"name": "hover", "select": {"type": "point", "on": "mouseover", "nearest": True,
                                                     "clear": "mouseout", "encodings": ["x"]}}],
             "encoding": {"opacity": {"condition": {"param": "hover", "empty": False, "value": 1},
                                      "value": 0},
                          "tooltip": [{"field": "t", "type": "temporal", "format": "%H:%M:%S", "title": "Waktu"},
                                      {"field": "v", "title": label},
                                      {"field": "state", "title": "State"},
                                      {"field": "src", "title": "Source IP"}]}},
        ],
    }


METRICS = [
    ("interval_ms", "INTERVAL", "ms antar sampel ESP32", "#22d3ee"),
    ("rtt_ms", "RTT", "ms ke /health Pi", "#a78bfa"),
    ("jitter_ms", "JITTER", "ms", "#f472b6"),
    ("packet_rate_pps", "PACKET RATE", "pps ke ESP32", "#34d399"),
]
metric_specs = {f: metric_spec(f, l, u, c) for f, l, u, c in METRICS}

# ── 3. Timeline insiden ────────────────────────────────────────────────────
EVENTS = ["DOS_CONFIRMED", "AUTO_BLOCK", "BLOCK_EXTENDED", "BLOCK_EXPIRED", "IGNORE_APPLIED",
          "EXPIRED_NO_ACTION", "TELEGRAM_ALERT_SENT", "TELEGRAM_ALERT_FAILED", "AUTO_BLOCK_FAILED",
          "RECOVERY_COMPLETE"]
EVENT_COLORS = ["#ff3b5c", "#e11d48", "#fb923c", "#64748b", "#facc15",
                "#eab308", "#2dd4bf", "#f43f5e", "#9f1239", "#60a5fa"]
timeline_spec = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "autosize": FIT,
    "padding": {"left": 4, "right": 12, "top": 8, "bottom": 4},
    "config": THEME,
    "title": {"text": "TIMELINE INSIDEN", "subtitle": "setiap titik = satu event keamanan",
              "subtitleColor": "#475569", "subtitleFont": MONO, "subtitleFontSize": 10},
    "data": es_hits([{"term": {"rule.groups": "garda_iot"}}, {"terms": {"data.event_name": EVENTS}}],
                    500, ["timestamp", "data.event_name", "data.case_id", "data.src_ip", "rule.id"]),
    "transform": [
        {"calculate": "toDate(datum._source.timestamp)", "as": "t"},
        {"calculate": "datum._source.data.event_name", "as": "ev"},
        {"calculate": "datum._source.data.case_id", "as": "case"},
        {"calculate": "datum._source.data.src_ip", "as": "src"},
    ],
    "encoding": {
        "x": {"field": "t", "type": "temporal", "title": None,
              "axis": {"format": "%H:%M:%S", "grid": True, "tickCount": 6, "labelOverlap": True}},
        "y": {"field": "ev", "type": "nominal", "title": None, "sort": EVENTS,
              "scale": {"domain": EVENTS}, "axis": {"grid": True, "labelLimit": 220}},
    },
    "layer": [
        {"mark": {"type": "circle", "size": 160, "opacity": 0.18},
         "encoding": {"color": {"field": "ev", "type": "nominal", "legend": None,
                                "scale": {"domain": EVENTS, "range": EVENT_COLORS}}}},
        {"mark": {"type": "circle", "size": 40, "opacity": 1},
         "encoding": {"color": {"field": "ev", "type": "nominal", "legend": None,
                                "scale": {"domain": EVENTS, "range": EVENT_COLORS}},
                      "tooltip": [{"field": "t", "type": "temporal", "format": "%H:%M:%S", "title": "Waktu"},
                                  {"field": "ev", "title": "Event"}, {"field": "case", "title": "Case"},
                                  {"field": "src", "title": "Source IP"}]}},
    ],
}

# ── 4. Jumlah event ────────────────────────────────────────────────────────
counts_spec = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "autosize": FIT,
    "padding": {"left": 4, "right": 14, "top": 8, "bottom": 4},
    "config": THEME,
    "title": {"text": "JUMLAH EVENT", "subtitle": "dalam rentang waktu dashboard",
              "subtitleColor": "#475569", "subtitleFont": MONO, "subtitleFontSize": 10},
    "data": {
        "url": {
            "index": INDEX,
            "body": {
                "size": 0,
                "query": time_range([{"term": {"rule.groups": "garda_iot"}},
                                     {"terms": {"data.event_name": EVENTS}}]),
                "aggs": {"ev": {"terms": {"field": "data.event_name", "size": 20}}},
            },
        },
        "format": {"property": "aggregations.ev.buckets"},
    },
    # Domain tetap: tanpa insiden, semua jenis event tetap tampil dengan sumbu 0.
    "encoding": {
        "y": {"field": "key", "type": "nominal", "sort": EVENTS, "title": None,
              "scale": {"domain": EVENTS, "paddingInner": 0.35}, "axis": {"labelLimit": 220}},
        "x": {"field": "doc_count", "type": "quantitative", "title": None, "stack": None,
              "scale": {"domain": {"unionWith": [0, 1]}, "nice": True},
              "axis": {"tickCount": 3, "grid": True, "format": "d"}},
    },
    "layer": [
        {"mark": {"type": "bar", "cornerRadiusEnd": 4},
         "encoding": {"color": {"field": "key", "type": "nominal", "legend": None,
                                "scale": {"domain": EVENTS, "range": EVENT_COLORS}}}},
        {"mark": {"type": "text", "align": "left", "dx": 5, "color": "#e6f1ff", "fontWeight": "bold"},
         "encoding": {"text": {"field": "doc_count"}}},
    ],
}

MARKDOWN = """**GARDA-IoT · cara membaca** — Kartu atas = sampel terbaru dari Raspberry Pi (merah = bahaya, kuning = waspada, biru = aman). Grafik telemetri: titik **merah/oranye** = sampel saat state serangan. Timeline = urutan DoS terkonfirmasi, auto block, blokir diperpanjang, Telegram, IGNORE, pemulihan. Rule: 100102 DoS · 100103 block · 100117 extended · 100107 IGNORE · 100105/100106 Telegram · 100151 telemetri.
"""

def saved_search(sid, title, query, columns):
    return {
        "id": sid,
        "type": "search",
        "attributes": {
            "title": title,
            "description": "",
            "hits": 0,
            "columns": columns,
            "sort": [["timestamp", "desc"]],
            "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"query": query, "language": "kuery"},
                "filter": [],
                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
            })},
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": PATTERN_ID}],
    }


objects = [
    {
        "id": PATTERN_ID,
        "type": "index-pattern",
        "attributes": {"title": INDEX, "timeFieldName": "timestamp"},
        "references": [],
    },
    {
        "id": "garda-markdown",
        "type": "visualization",
        "attributes": {
            "title": "GARDA · Petunjuk",
            "visState": json.dumps({"title": "GARDA · Petunjuk", "type": "markdown", "aggs": [],
                                    "params": {"markdown": MARKDOWN, "fontSize": 12, "openLinksInNewTab": False}}),
            "uiStateJSON": "{}", "description": "", "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
        },
        "references": [],
    },
    vega_vis("garda-vega-status", "GARDA · Status live", status_spec),
    *[vega_vis(f"garda-vega-{f.split('_')[0]}", f"GARDA · {l.title()}", metric_specs[f])
      for f, l, _u, _c in METRICS],
    vega_vis("garda-vega-timeline", "GARDA · Timeline insiden", timeline_spec),
    vega_vis("garda-vega-counts", "GARDA · Jumlah event", counts_spec),
    saved_search(
        "garda-search-incidents", "GARDA · Catatan insiden",
        "rule.groups:garda_iot and not rule.id:100151 and not data.event_name:(STATE_TRANSITION or ANOMALY_DETECTED or ANOMALY_CLEARED)",
        ["rule.id", "data.event_name", "data.case_id", "data.src_ip", "data.rtt_ms",
         "data.ignore_action", "data.reason", "rule.description"],
    ),
    saved_search(
        "garda-search-telemetry", "GARDA · Telemetri mentah", "rule.id:100151",
        ["data.final_state", "data.interval_ms", "data.rtt_ms", "data.jitter_ms",
         "data.packet_rate_pps", "data.src_ip", "data.attribution", "data.ips_action", "data.label"],
    ),
]

panels = [
    ("garda-vega-status", "visualization", 0, 0, 48, 6),
    ("garda-vega-interval", "visualization", 0, 6, 12, 11),
    ("garda-vega-rtt", "visualization", 12, 6, 12, 11),
    ("garda-vega-jitter", "visualization", 24, 6, 12, 11),
    ("garda-vega-packet", "visualization", 36, 6, 12, 11),
    ("garda-vega-timeline", "visualization", 0, 17, 30, 13),
    ("garda-vega-counts", "visualization", 30, 17, 18, 13),
    ("garda-search-incidents", "search", 0, 30, 48, 16),
    ("garda-search-telemetry", "search", 0, 46, 48, 14),
    ("garda-markdown", "visualization", 0, 60, 48, 4),
]
panels_json, refs = [], []
for i, (oid, otype, x, y, w, h) in enumerate(panels, start=1):
    ref = f"panel_{i}"
    panels_json.append({"version": "2.19.0", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
                        "panelIndex": str(i), "panelRefName": ref,
                        # Panel Vega punya judul sendiri di dalam grafik.
                        "embeddableConfig": {"hidePanelTitles": True} if oid.startswith("garda-vega-") else {}})
    refs.append({"name": ref, "type": otype, "id": oid})

objects.append({
    "id": "garda-soc-dashboard",
    "type": "dashboard",
    "attributes": {
        "title": "GARDA-IoT · SOC near real-time",
        "description": "Insiden DoS, aksi IPS, Telegram, dan telemetri ESP32 dari Raspberry Pi.",
        "hits": 0,
        "panelsJSON": json.dumps(panels_json),
        "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "version": 1,
        "timeRestore": True,
        "timeFrom": "now-15m",
        "timeTo": "now",
        "refreshInterval": {"pause": False, "value": 5000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
    },
    "references": refs,
})

out = os.path.join(HERE, "garda_dashboard.ndjson")
with open(out, "w", encoding="utf-8") as f:
    for obj in objects:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

# Simpan spesifikasi Vega terpisah agar mudah diuji/diedit.
specs = {"status": status_spec, "timeline": timeline_spec, "counts": counts_spec,
         **{f"metric_{f}": sp for f, sp in metric_specs.items()}}
for old in ("vega_telemetry.json",):
    if os.path.exists(os.path.join(HERE, old)):
        os.remove(os.path.join(HERE, old))
for name, spec in specs.items():
    with open(os.path.join(HERE, f"vega_{name}.json"), "w", encoding="utf-8") as f:
        json.dump(spec, f, indent=2, ensure_ascii=False)
print(f"[OK] {out} ({len(objects)} objek)")
