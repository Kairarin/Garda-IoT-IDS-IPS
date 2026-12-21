#!/usr/bin/env python3
"""
Membuat garda_dashboard.ndjson (saved objects Wazuh Dashboard / OpenSearch
Dashboards) untuk GARDA-IoT.

Jalankan:  python3 wazuh/dashboard/build_dashboard.py
Impor   :  Wazuh Dashboard -> Dashboards Management -> Saved objects -> Import
           (atau otomatis oleh deploy/install_wazuh.sh)

Isi dashboard "GARDA-IoT · SOC near real-time" (refresh 5 detik, 15 menit):
  - Status terakhir (state IDS, aksi IPS, IP penyerang, atribusi, label)
  - Grafik telemetri real-time: interval, RTT, jitter, packet rate
    (titik merah = sampel saat serangan)
  - Jumlah event keamanan (DoS confirmed, auto block, IGNORE, Telegram, ...)
  - Catatan insiden (tabel event lengkap dengan case_id, IP, aksi)
  - Telemetri mentah (tabel)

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


STATE_COLORS = {
    "domain": ["NORMAL", "SUSPICIOUS", "UNDER MONITORING", "CONFIRMED DOS ATTACK",
               "DOS ATTACK IN PROGRESS", "RECOVERY MONITORING", "ML NOT READY"],
    "range": ["#3fb68b", "#e0b341", "#f08c3a", "#e5484d", "#b3262b", "#4c9ee8", "#8a8f98"],
}

# ── 1. Telemetri real-time ──────────────────────────────────────────────────
telemetry_spec = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "title": {"text": "Telemetri ESP32 (real-time)", "anchor": "start"},
    "autosize": "none",
    "padding": 10,
    "data": {
        "url": {
            "index": INDEX,
            "body": {
                "size": 4000,
                "query": time_range([{"term": {"rule.id": "100151"}}]),
                "sort": [{"timestamp": {"order": "asc"}}],
                "_source": ["timestamp", "data.interval_ms", "data.rtt_ms", "data.jitter_ms",
                            "data.packet_rate_pps", "data.final_state", "data.src_ip"],
            },
        },
        "format": {"property": "hits.hits"},
    },
    "transform": [
        {"calculate": "toDate(datum._source.timestamp)", "as": "t"},
        {"calculate": "datum._source.data.final_state || 'UNKNOWN'", "as": "state"},
        {"calculate": "toNumber(datum._source.data.interval_ms)", "as": "Interval (ms)"},
        {"calculate": "toNumber(datum._source.data.rtt_ms)", "as": "RTT (ms)"},
        {"calculate": "toNumber(datum._source.data.jitter_ms)", "as": "Jitter (ms)"},
        {"calculate": "toNumber(datum._source.data.packet_rate_pps)", "as": "Packet rate (pps)"},
        {"fold": ["Interval (ms)", "RTT (ms)", "Jitter (ms)", "Packet rate (pps)"], "as": ["metric", "value"]},
        {"filter": "isValid(datum.value)"},
    ],
    "facet": {"row": {"field": "metric", "type": "nominal", "title": None,
                      "sort": ["Interval (ms)", "RTT (ms)", "Jitter (ms)", "Packet rate (pps)"],
                      "header": {"labelAngle": 0, "labelAlign": "left", "labelFontWeight": "bold"}}},
    "spec": {
        "width": 1100, "height": 90,
        "layer": [
            {"mark": {"type": "line", "strokeWidth": 1.5, "color": "#62a8e8"},
             "encoding": {"x": {"field": "t", "type": "temporal", "title": None,
                                "axis": {"format": "%H:%M:%S"}},
                          "y": {"field": "value", "type": "quantitative", "title": None}}},
            {"mark": {"type": "point", "filled": True, "size": 22},
             "encoding": {"x": {"field": "t", "type": "temporal"},
                          "y": {"field": "value", "type": "quantitative"},
                          "color": {"field": "state", "type": "nominal", "title": "State IDS",
                                    "scale": STATE_COLORS},
                          "tooltip": [{"field": "t", "type": "temporal", "format": "%H:%M:%S", "title": "Waktu"},
                                      {"field": "metric"}, {"field": "value"}, {"field": "state"},
                                      {"field": "_source.data.src_ip", "title": "Source IP"}]}},
        ],
    },
    "resolve": {"scale": {"y": "independent"}},
}

# ── 2. Jumlah event keamanan ───────────────────────────────────────────────
EVENTS = ["DOS_CONFIRMED", "AUTO_BLOCK", "BLOCK_EXTENDED", "BLOCK_EXPIRED", "IGNORE_APPLIED",
          "EXPIRED_NO_ACTION", "TELEGRAM_ALERT_SENT", "TELEGRAM_ALERT_FAILED", "AUTO_BLOCK_FAILED",
          "RECOVERY_COMPLETE"]
counts_spec = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "title": {"text": "Jumlah event (rentang waktu dashboard)", "anchor": "start"},
    "autosize": "none",
    "padding": 10,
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
    # Saat belum ada insiden, Vega memberi peringatan "Infinite extent" yang
    # tampil sebagai banner. Sumbu sudah diberi domain tetap, jadi aman disembunyikan.
    "config": {"kibana": {"hideWarnings": True}},
    "width": 380,
    "height": {"step": 22},
    "layer": [
        {"mark": {"type": "bar", "cornerRadiusEnd": 3},
         # Domain tetap: tanpa insiden di rentang waktu, panel tetap menampilkan
         # semua jenis event dengan nilai 0 (bukan peringatan "Infinite extent").
         "encoding": {"y": {"field": "key", "type": "nominal", "sort": EVENTS, "title": None,
                            "scale": {"domain": EVENTS}},
                      "x": {"field": "doc_count", "type": "quantitative", "title": None,
                            "stack": None, "scale": {"domain": {"unionWith": [0, 1]}}},
                      "color": {"field": "key", "type": "nominal", "legend": None,
                                "scale": {"domain": EVENTS,
                                          "range": ["#e5484d", "#b3262b", "#f08c3a", "#8a8f98", "#e0b341",
                                                    "#c9a23a", "#3fb68b", "#d6336c", "#7a1f1f", "#4c9ee8"]}}}},
        {"mark": {"type": "text", "align": "left", "dx": 4},
         "encoding": {"y": {"field": "key", "type": "nominal", "sort": EVENTS},
                      "x": {"field": "doc_count", "type": "quantitative"},
                      "text": {"field": "doc_count"}}},
    ],
}

# ── 3. Status terakhir ─────────────────────────────────────────────────────
status_spec = {
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "title": {"text": "Status terakhir dari Raspberry Pi", "anchor": "start"},
    "autosize": "none",
    "padding": 10,
    "data": {
        "url": {
            "index": INDEX,
            "body": {
                "size": 1,
                "query": time_range([{"term": {"rule.id": "100151"}}]),
                "sort": [{"timestamp": {"order": "desc"}}],
                "_source": ["timestamp", "data"],
            },
        },
        "format": {"property": "hits.hits"},
    },
    "transform": [
        {"calculate": "datum._source.data", "as": "d"},
        {"calculate": "["
                      "'Waktu sampel   : ' + timeFormat(toDate(datum._source.timestamp), '%d %b %H:%M:%S'),"
                      "'State IDS      : ' + datum.d.final_state,"
                      "'Counter IDS    : ' + datum.d.attack_counter + '/' + datum.d.attack_threshold"
                      " + '   IPS: ' + datum.d.ips_counter + '/' + datum.d.ips_threshold,"
                      "'Aksi IPS       : ' + (datum.d.ips_action || '-')"
                      " + (datum.d.block_active == 'true' ? '  (blokir aktif)' : ''),"
                      "'Source IP      : ' + datum.d.src_ip + '  (atribusi: ' + (datum.d.attribution || '-') + ')',"
                      "'Lalu lintas    : ' + (datum.d.flow_pps || '-') + ' pps, dibuang ' + (datum.d.dropped_pps || '-') + ' pps',"
                      "'RTT / interval : ' + datum.d.rtt_ms + ' ms / ' + datum.d.interval_ms + ' ms',"
                      "'Label dataset  : ' + (datum.d.label || '-') + ' ' + (datum.d.run_id || '')"
                      "]", "as": "lines"},
        {"flatten": ["lines"]},
        {"window": [{"op": "row_number", "as": "row"}]},
    ],
    "width": 420,
    "height": 200,
    "config": {"view": {"stroke": None}, "axis": {"grid": False}},
    "mark": {"type": "text", "align": "left", "baseline": "top", "font": "monospace", "fontSize": 13},
    "encoding": {
        "x": {"value": 4},
        "y": {"field": "row", "type": "ordinal", "axis": None},
        "text": {"field": "lines"},
        "color": {"condition": {"test": "indexof(datum.lines, 'ATTACK') >= 0 || indexof(datum.lines, 'BLOCK') >= 0",
                                "value": "#e5484d"}, "value": "#c9d1d9"},
    },
}

MARKDOWN = """### GARDA-IoT · cara membaca dashboard

* **Status terakhir**: sampel telemetri paling baru dari Raspberry Pi (diperbarui tiap 5 detik).
* **Telemetri**: interval, RTT, jitter, dan packet rate dari ESP32. Titik **merah** = sampel saat state serangan.
* **Jumlah event**: berapa kali DoS terkonfirmasi, auto block, blokir diperpanjang, IGNORE dari Telegram, dll.
* **Catatan insiden**: setiap event dengan waktu, `case_id`, IP penyerang, dan aksi. Klik baris untuk detail.

Rule: 100102 DoS confirmed · 100103 auto block · 100117 blokir diperpanjang · 100107 IGNORE ·
100109 tanpa respons operator · 100105/100106 Telegram · 100151 telemetri.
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
    vega_vis("garda-vega-status", "GARDA · Status terakhir", status_spec),
    vega_vis("garda-vega-counts", "GARDA · Jumlah event", counts_spec),
    vega_vis("garda-vega-telemetry", "GARDA · Telemetri real-time", telemetry_spec),
    saved_search(
        "garda-search-incidents", "GARDA · Catatan insiden",
        "rule.groups:garda_iot and not rule.id:100151 and not data.event_name:STATE_TRANSITION",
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
    ("garda-vega-status", "visualization", 0, 0, 16, 13),
    ("garda-vega-counts", "visualization", 16, 0, 16, 13),
    ("garda-markdown", "visualization", 32, 0, 16, 13),
    ("garda-vega-telemetry", "visualization", 0, 13, 48, 22),
    ("garda-search-incidents", "search", 0, 35, 48, 18),
    ("garda-search-telemetry", "search", 0, 53, 48, 15),
]
panels_json, refs = [], []
for i, (oid, otype, x, y, w, h) in enumerate(panels, start=1):
    ref = f"panel_{i}"
    panels_json.append({"version": "2.19.0", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
                        "panelIndex": str(i), "embeddableConfig": {}, "panelRefName": ref})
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
for name, spec in (("telemetry", telemetry_spec), ("counts", counts_spec), ("status", status_spec)):
    with open(os.path.join(HERE, f"vega_{name}.json"), "w", encoding="utf-8") as f:
        json.dump(spec, f, indent=2, ensure_ascii=False)
print(f"[OK] {out} ({len(objects)} objek)")
