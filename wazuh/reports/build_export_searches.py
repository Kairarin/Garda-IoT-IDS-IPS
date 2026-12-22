#!/usr/bin/env python3
"""Saved search Wazuh per kategori, untuk ekspor CSV (Discover / plugin Reporting).

Menulis garda_export_searches.ndjson di folder ini. Id memakai awalan
"garda-export-" sehingga TIDAK menimpa dashboard v3 (garda-soc-dashboard,
garda-search-*). Pasang dengan deploy_remote.py milik dashboard v3, yang
membuat backup + rollback dulu:

  cat garda_export_searches.ndjson | ssh zidan@<wazuh> \
      'sudo python3 ~/garda-dashboard-v3/deploy_remote.py'

Kolom pertama selalu data.timestamp = jam Raspberry Pi. Pakai kolom itu untuk
analisis, bukan @timestamp/timestamp Wazuh: jam VM Wazuh pernah tertinggal
saat laptop tidur (malam 21-22 Des 2026).
"""
import json
import os

INDEX_REF = "garda-alerts"          # index pattern yang sudah dipakai dashboard v3
BASE = ["data.timestamp", "data.event_name", "data.case_id"]

SEARCHES = [
    ("garda-export-insiden", "GARDA · Ekspor · Insiden & respons IPS",
     "DoS terkonfirmasi, auto block, perpanjangan, blokir berakhir, unblock, pulih.",
     "rule.groups:(garda_confirmed or garda_firewall or garda_recovery or garda_repeat_offender) "
     "or rule.id:100100",
     BASE + ["data.src_ip", "data.target_ip", "data.block_duration_seconds", "data.dropped_pps",
             "data.offender_strike", "data.xai_reason", "data.mitre.ics.id", "data.mitre.enterprise.id",
             "rule.id", "rule.level", "rule.description"]),
    ("garda-export-deteksi", "GARDA · Ekspor · Deteksi IDS",
     "Anomali ML, konfirmasi yang ditahan gerbang trafik, transisi state.",
     "rule.groups:(garda_anomaly or garda_gate) "
     "or (rule.groups:garda_event and data.event_name:(ANOMALY_CLEARED or STATE_TRANSITION))",
     BASE + ["data.src_ip", "data.attack_counter", "data.flow_pps", "data.xai_top_feature",
             "data.xai_reason", "rule.id", "rule.description"]),
    ("garda-export-notifikasi", "GARDA · Ekspor · Notifikasi SOC (Telegram)",
     "Alert dan laporan lanjutan Telegram, terkirim/gagal/tertunda, error bot.",
     "rule.groups:garda_notification",
     BASE + ["data.kind", "data.latency_seconds", "data.attempt", "data.error", "rule.id", "rule.description"]),
    ("garda-export-operator", "GARDA · Ekspor · Aksi operator (audit)",
     "IGNORE, unblock manual, keputusan kedaluwarsa, reset pelaku.",
     "rule.groups:garda_operator_action",
     BASE + ["data.src_ip", "data.source", "data.reason", "rule.id", "rule.description"]),
    ("garda-export-eksperimen", "GARDA · Ekspor · Eksperimen (label uji)",
     "Perubahan label normal/dos dari dos_attack.py (ground truth run uji).",
     "rule.groups:garda_experiment",
     BASE + ["data.label", "data.run_id", "data.scenario", "rule.description"]),
    ("garda-export-sistem", "GARDA · Ekspor · Sistem",
     "Restart, kasus terputus restart, event GARDA lain.",
     "rule.groups:garda_system or (rule.groups:garda_event and not data.event_name:"
     "(ANOMALY_CLEARED or STATE_TRANSITION or LABEL_CHANGED))",
     BASE + ["rule.id", "rule.level", "rule.description"]),
    ("garda-export-telemetri", "GARDA · Ekspor · Telemetri ESP32",
     "Sampel telemetri (rule 100151). CSV Reporting dibatasi 10.000 baris: pakai rentang pendek, "
     "atau layanan Laporan & Log di Pi (port 5080) untuk rentang panjang.",
     "rule.id:100151",
     ["data.timestamp", "data.final_state", "data.interval_ms", "data.rtt_ms", "data.jitter_ms",
      "data.packet_rate_pps", "data.rf_prediction", "data.xgb_prediction", "data.attack_counter",
      "data.ips_action", "data.block_active", "data.src_ip", "data.flow_pps", "data.dropped_pps",
      "data.label"]),
    ("garda-export-kritis", "GARDA · Ekspor · Alert kritis (level >= 10)",
     "Semua alert GARDA level 10 ke atas, untuk laporan manajemen.",
     "rule.groups:garda_iot and rule.level >= 10",
     BASE + ["data.src_ip", "rule.id", "rule.level", "rule.description"]),
]


def obj(sid, title, desc, query, cols):
    return {
        "id": sid, "type": "search",
        "attributes": {
            "title": title, "description": desc, "hits": 0, "columns": cols,
            "sort": [["timestamp", "desc"]], "version": 1,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"query": query, "language": "kuery"}, "filter": [],
                "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})},
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                        "type": "index-pattern", "id": INDEX_REF}],
        "migrationVersion": {"search": "7.9.3"},
    }


def main():
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "garda_export_searches.ndjson")
    with open(out, "w") as f:
        for s in SEARCHES:
            assert s[0].startswith("garda-export-")
            f.write(json.dumps(obj(*s), ensure_ascii=False) + "\n")
    print(f"{len(SEARCHES)} saved search -> {out}")


if __name__ == "__main__":
    main()
