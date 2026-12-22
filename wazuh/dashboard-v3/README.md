# Dashboard Wazuh v3 (live) · tampilan "Kokpit"

Tata letak Kokpit (biru es, kartu): header TSVB `garda-tsvb-header` (judul + tombol **Unduh laporan**
dan pintasan Shift/Harian/Mingguan/Bulanan ke `/api/garda-reports/`), status langsung 5 kartu
(state IDS + strip per menit, counter stateful, IPS nftables, ensemble ML, link ESP32→Pi),
telemetri 2×2 dengan kursor sinkron, linimasa insiden, statistik insiden + respons median per
case_id, analisis ancaman (XAI, MITRE ATT&CK, tangga durasi blokir), log insiden, telemetri mentah.
Bilah lama `garda-md-launchbar` tidak dipakai lagi (objeknya tidak dihapus oleh deploy).

Sumber dashboard yang sedang dipakai di Wazuh Dashboard (menggantikan `wazuh/dashboard/` v2
dan `deploy/scripts/import_dashboard.sh`, yang sudah usang).

```bash
python3 build_v3.py                                   # -> out3/garda_dashboard_v3.ndjson + out3/specs/
cat out3/garda_dashboard_v3.ndjson | ssh zidan@<wazuh> 'sudo python3 ~/garda-dashboard-v3/deploy_remote.py'
```

`deploy_remote.py` menulis saved objects langsung ke indeks `.kibana` dengan sertifikat admin
wazuh-indexer, dan lebih dulu membuat backup + `rollback.sh` di `/var/backups/garda-dashboard-<waktu>/`.

`render_v3.py` (opsional) merender tiap panel dengan data asli + font Wazuh di Chrome headless dan
mengaudit teks terpotong/keluar/bertumpuk. Butuh `../render/node_modules/vega` dan `../fonts`.
`GARDA_WAZUH_SSH=<host>` mengganti tujuan SSH untuk mengambil data (bawaan `zidan@192.168.1.78`).
