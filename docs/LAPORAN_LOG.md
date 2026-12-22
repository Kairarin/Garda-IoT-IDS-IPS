# Laporan & Log: unduh log GARDA per kategori dan periode

**Cara utama (22 Des): di dalam Wazuh.** Klik **⬇ Laporan & Log — unduh** di atas dashboard
GARDA-IoT · SOC, atau buka `https://<alamat Wazuh>/api/garda-reports/` (login Wazuh yang sama).
Pilih periode → pilih isi (laporan ringkas, log keamanan, telemetri, data riset) → Unduh.
Halaman ini plugin server-only `wazuh/plugin/gardaReports`; server Wazuh mengambil data dari
layanan laporan di Pi lewat Tailscale. Pasang di VM Wazuh:

```bash
sudo bash deploy/scripts/deploy_wazuh_reports_plugin.sh      # restart wazuh-dashboard saja, auto-rollback
```

Setelah upgrade Wazuh, jalankan lagi (versi plugin harus sama dengan versi OpenSearch Dashboards).

Ada dua jalur. Keduanya hanya membaca data; deteksi dan blokir tidak terganggu.

| | Layanan Laporan & Log di Pi (utama) | Wazuh Dashboard (pelengkap) |
|---|---|---|
| Alamat | `http://100.67.145.12:5080/` (IP Tailscale Pi), atau tombol **Laporan & Log** di dashboard Pi bila dashboard dibuka lewat Tailscale | `https://localhost:8443` / `https://100.95.135.96` |
| Sumber | `/var/log/garda-iot/*.jsonl` (+ hasil rotasi) dan dataset CSV | indeks `wazuh-alerts-*` |
| Jam | jam Raspberry Pi | jam VM Wazuh (pernah tertinggal saat laptop tidur) |
| Batas | 93 hari per unduhan, 400 bagian | CSV Reporting maks. 10.000 baris |
| Isi | CSV, JSONL asli, laporan HTML siap cetak, SHA256SUMS | CSV / XLSX dari saved search, PDF dashboard |
| Butuh Wazuh menyala | tidak | ya |

## 1. Layanan Laporan & Log di Pi

**Periode** (mengikuti kebiasaan SOC): 1/3/6 jam (tinjauan insiden), shift 8/12 jam
(serah terima), 24 jam (harian), 7/14 hari (mingguan), 30 hari (bulanan), atau kustom.

**Pecah**: satu paket, per jam, per shift (00/08/16 WIB), per hari (00:00), per minggu (Senin).
Setiap bagian punya foldernya sendiri dan `laporan.html`; ada juga
`LAPORAN_SELURUH_PERIODE.html` dan `RINGKASAN_PER_BAGIAN.csv`.

**Kategori**

| Kategori | Isi |
|---|---|
| Insiden & respons IPS | DOS_CONFIRMED, AUTO_BLOCK, BLOCK_EXTENDED/EXPIRED, UNBLOCK, RECOVERY_COMPLETE |
| Deteksi IDS | ANOMALY_DETECTED/CLEARED, DOS_CONFIRM_HELD, STATE_TRANSITION |
| Notifikasi SOC | TELEGRAM_* |
| Aksi operator | IGNORE_*, EXPIRED_NO_ACTION, OFFENDER_RESET |
| Eksperimen | LABEL_CHANGED (ground truth dos_attack.py) |
| Sistem | event lain |
| Telemetri ESP32 | mentah, atau diringkas per 10 detik / per menit |
| Dataset ML | baris `dataset_realtime_log.csv` apa adanya |

**Template satu klik**: Laporan shift, Laporan harian, Laporan mingguan, Laporan bulanan,
Paket data riset.

**Isi laporan HTML**: KPI, waktu respons (anomali→konfirmasi, konfirmasi→Telegram/blokir/pulih,
awal serangan uji→deteksi/blokir), daftar insiden, run uji, ketersediaan telemetri dan jeda,
tingkat salah tebak ML per sampel, distribusi state, jumlah event, pemetaan MITRE ATT&CK/D3FEND,
catatan metodologi. Cetak ke PDF dari browser (Ctrl+P).

**Keamanan**: tanpa login, jadi default HANYA dari Tailscale (100.64.0.0/10). Perangkat lain di WiFi
rumah/kantor dan loopback ditolak. Menambah jaringan: `GARDA_REPORTS_ALLOWED_NETS` di garda.env. Menolak
permintaan lewat proxy/tunnel, satu ekspor dalam satu waktu, menolak bila disk Pi < 512 MB,
CSV dinetralkan dari formula Excel. Service berjalan dengan prioritas CPU dan disk rendah.

**Pasang** (tidak merestart garda-ids):

```bash
cd ~/Garda-IoT-IDS-IPS && git pull
sudo bash deploy/scripts/deploy_reports_pi.sh
# rollback: sudo bash /var/backups/garda-reports-pi-<waktu>/rollback.sh
```

`install_pi.sh` juga memasangnya untuk instalasi baru.

**Tes**: `python3 tests/test_reports.py edge-server`

## 2. Wazuh: tombol Laporan & Log, saved search per kategori, Reporting

Di atas dashboard **GARDA-IoT · SOC near real-time** ada bar tombol **Laporan & Log**
(Semua pilihan unduh · Shift 8 jam · Harian · Mingguan · Bulanan). Tombol template membuka
halaman unduh di Pi dengan pilihan sudah terisi (`?tpl=shift|harian|mingguan|bulanan|riset`).
"Semua pilihan unduh" membuka dashboard baru **GARDA-IoT · Laporan & Log**: 6 tombol unduh dari Pi,
9 tombol ke saved search Wazuh + Reporting, dan tabel insiden/notifikasi/operator/alert kritis.
Tombol ke Pi hanya jalan di perangkat yang tersambung Tailscale.

Pasang (backup + rollback otomatis, panel v3 lain tidak berubah):

```bash
python3 wazuh/dashboard-v3/build_v3.py
cat wazuh/dashboard-v3/out3/garda_dashboard_v3.ndjson | ssh zidan@100.95.135.96 \
    'sudo python3 ~/garda-dashboard-v3/deploy_remote.py'
```

Hanya saved search (tanpa tombol):

```bash
python3 wazuh/reports/build_export_searches.py
cat wazuh/reports/garda_export_searches.ndjson | ssh zidan@100.95.135.96 \
    'sudo python3 ~/garda-dashboard-v3/deploy_remote.py'
```

Ini menambah 8 saved search berawalan `GARDA · Ekspor ·` (insiden, deteksi, notifikasi,
operator, eksperimen, sistem, telemetri, alert kritis). Id-nya `garda-export-*`, jadi dashboard
v3 tidak tertimpa. `deploy_remote.py` membuat backup + `rollback.sh` lebih dulu.

**Unduh sekali**: Discover → Open → pilih `GARDA · Ekspor · …` → atur waktu → menu
**Reporting** di kanan atas → Download CSV (atau XLSX).

**Terjadwal**: menu ☰ → Explore → **Reporting** → Create → Report source: *Saved search* →
pilih saved search → Time range (mis. 24 jam terakhir) → File format CSV → Report trigger:
*Schedule*, Recurring Daily 07:00 → Create. Hasilnya tersedia di halaman Reporting.

Kolom pertama setiap saved search adalah `data.timestamp` (jam Pi). Gunakan kolom ini untuk
analisis karena jam VM Wazuh bisa salah (malam 21–22 Des 2026).
