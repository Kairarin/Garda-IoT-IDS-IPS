# Dashboard Wazuh v3 (live)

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
