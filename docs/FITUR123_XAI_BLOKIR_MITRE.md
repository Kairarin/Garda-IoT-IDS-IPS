# Fitur 1–3: alasan alert (XAI), blokir bertingkat, MITRE ATT&CK

Dipasang 21-12-2026 di testbed (Raspberry Pi 192.168.1.19, Wazuh 4.14.10 di 192.168.1.78).
Semua perubahan punya backup + `rollback.sh` (lihat bagian Rollback).

## 1. Alasan alert yang dapat dijelaskan (XAI)

**Masalah.** Operator hanya melihat "RF = dos, XGB = dos" tanpa tahu *mengapa*. Untuk paper dan untuk triase SOC, setiap alert butuh alasan yang dapat diverifikasi.

**Cara kerja** (`edge-server/garda_xai.py`):

- Nilai SHAP **TreeSHAP path-dependent yang eksak** untuk kedua model (Lundberg dkk.).
  - Random Forest: dengan M = 4 fitur, semua 2^4 = 16 koalisi dihitung langsung per daun, lalu digabung dengan bobot Shapley. Identik dengan `shap.TreeExplainer(feature_perturbation="tree_path_dependent")` (selisih maks ~1e-14, diuji `tests/test_xai.py`). Satuan: probabilitas P(DoS).
  - XGBoost: TreeSHAP bawaan (`pred_contribs=True`), satuan log-odds; tanda dibalik karena kelas 1 encoder = `normal`.
  - Sifat aditif terjamin: base + ΣSHAP = keluaran model.
- **Atribusi tingkat jendela**: SHAP dirata-rata pada sampel `DOS INDICATED` di jendela konfirmasi (K = 10 sampel), bukan satu sampel.
- **Porsi ensemble** per fitur = rata-rata porsi |SHAP| RF dan XGB (masing-masing dinormalisasi ke 1). Arah = tanda jumlah SHAP ternormalisasi (`dos` mendorong ke DoS).
- **Deviasi dari normal**: median fitur di jendela dibanding median bergulir 600 sampel NORMAL terbaru (cadangan: median data latih n = 124.727: interval 659 ms, RTT 20 ms, jitter 2 ms, 1,7 pps).
- Dihitung **sekali per insiden** (saat `DOS_CONFIRMED` dan `DOS_CONFIRM_HELD`), bukan per sampel. Waktu hitung di Pi 5: **~6–14 ms** (12 sampel). Kegagalan XAI tidak pernah menghentikan deteksi (`xai_status = error:…`, `xai_reason = unavailable`).
- Tanpa library `shap` di Pi (hanya numpy + xgboost yang sudah ada).

**Keluaran** (event `DOS_CONFIRMED` / `DOS_CONFIRM_HELD` di `events.jsonl`):

| Field | Contoh |
|---|---|
| `xai_reason` | `packet_rate 69.6pps (normal 1.7, x41) 86%` |
| `xai_top_feature`, `xai_top_share` | `packet_rate`, `0.8635` |
| `xai.features.<fitur>` | `value`, `share`, `direction`, `shap_rf`, `shap_xgb`, `rank`, `baseline`, `ratio` |
| `xai.p_dos_rf`, `xai.p_dos_xgb`, `xai.window_samples`, `xai.baseline_source`, `xai.compute_ms`, `xai.method`, `xai.version` | |

Log teks Wazuh (`/var/log/ids_alerts.log`, baris `CONFIRMED_DOS_ATTACK`) mendapat token `xai_top=packet_rate:86` (didekode ke field `xai_top`). Tidak ada array atau null di event (aman untuk decoder JSON Wazuh).

Contoh yang teruji di Pi: serangan flood → `packet_rate` 86 %; WiFi lambat yang ditahan gerbang → `rtt_ms` 75 % + `jitter_ms` 17 % (jadi gerbang bukti trafik dan XAI saling menguatkan).

Konfigurasi: `GARDA_XAI_ENABLED=1`, `GARDA_XAI_BASELINE_SAMPLES=600`.

## 2. Blokir bertingkat untuk pelaku berulang

**Masalah.** Blokir tetap 60 detik bisa diakali serangan putus-sambung (*pulsing*): serang, tunggu blokir habis, serang lagi.

**Cara kerja** (`edge-server/garda_offenders.py` + `server.py`):

- Tangga durasi `GARDA_BLOCK_LADDER=60,600,3600` (60 detik → 10 menit → 1 jam; pelanggaran ke-4 dst. tetap 1 jam).
- Jendela ingatan `GARDA_OFFENDER_WINDOW_SECONDS=86400` (24 jam), disimpan atomik di `/var/lib/garda-iot/offenders.json` (tahan restart; file rusak di-rename `.corrupt-<waktu>` lalu mulai kosong).
- Hanya **blokir baru** yang menambah pelanggaran. Perpanjangan selama serangan berlanjut (watchdog `BLOCK_EXTENDED`) dan blokir yang masih aktif **tidak** dihitung ulang.
- Timeout set nftables per elemen: `blocked_attackers` = durasi tangga, `cooldown_guard` = durasi + 300 detik (6 perintah dalam satu transaksi atomik `nft -f`).
- Logika memori `cooldown_guard` lama tetap ada: pelaku yang kembali saat masih diingat diblokir pada sampel DoS pertama.
- `IGNORE` dari Telegram dan reset operator menghapus riwayat IP tersebut.
- Ablasi perilaku lama: `GARDA_BLOCK_LADDER=60`.
- **Aturan perpanjangan (22-12-2026):** watchdog hanya memperpanjang blokir bila paket yang dibuang >= `GARDA_FLOW_MIN_PPS` (5 pps) bertahan `GARDA_BLOCK_EXTEND_SAMPLES` sampel berturut-turut (bawaan 2, sampel tiap ±2 detik). Pada run 22-12-2026 terlihat lonjakan 5,9 pps tepat di umur blokir ±79 detik (kedua run) dan ±159 detik (run 2) setelah serangan berhenti: retransmisi TCP dari koneksi yang masih terbuka saat blokir dipasang (backoff eksponensial). Lonjakan itu hanya satu sampel; dengan aturan lama ia memperpanjang blokir run 2 sekitar 80 detik. Serangan nyata membuang paket terus-menerus (±15 pps di setiap sampel) sehingga tetap diperpanjang. Event `BLOCK_EXTENDED` memuat `consecutive_samples`; `/status` memuat `ips_extend_rule` (termasuk jumlah lonjakan yang diabaikan). Ablasi: `GARDA_BLOCK_EXTEND_SAMPLES=1`.

**Event**: `AUTO_BLOCK` mendapat `block_duration_seconds`, `offender_strike`, `escalated` (`true` bila pelanggaran > 1), `next_block_seconds`, `block_ladder`, `offender_window_hours`. `BLOCK_EXPIRED` memuat `configured_block_seconds`. Event baru `OFFENDER_RESET`.

**Reset di antara run eksperimen** (penting agar data riset sebanding):

```bash
garda-reset-ips --status   # lihat tangga, pelanggaran, blokir berikutnya
garda-reset-ips            # lepas blokir + memori pelaku, hapus riwayat (IDS harus NORMAL)
garda-reset-ips --force    # tetap reset walau penyerang masih mengirim
```

Endpoint `POST /ips/reset`: hanya dari loopback (tanpa header proxy), wajib token operator (`/etc/garda-iot/operator.token`), hanya untuk IP penguji, ditolak (409) saat siklus serangan aktif. `dos_attack.py` memberi peringatan bila IP penguji masih diblokir saat run dimulai.

## 3. MITRE ATT&CK (ICS + Enterprise) dan D3FEND

| Tag | Arti | Di mana |
|---|---|---|
| ICS **T0814** Denial of Service · taktik Inhibit Response Function (TA0107) | DoS terhadap perangkat OT/IoT | `data.mitre.ics.*` pada `DOS_CONFIRMED` |
| Enterprise **T1499.002** Endpoint DoS: Service Exhaustion Flood · Impact (TA0040) | HTTP flood ke layanan perangkat | `data.mitre.enterprise.*` + `rule.mitre` (rule 100102, 100127) |
| D3FEND **D3-ITF** Inbound Traffic Filtering · Isolate | respons nftables | `data.d3fend.*` pada `AUTO_BLOCK` / `BLOCK_EXTENDED` |

Database MITRE di Wazuh 4.14 hanya berisi Enterprise, jadi tag ICS dikirim oleh produsen (Pi) sebagai field data. Tag `rule.mitre` hanya dipasang pada 100102 dan 100127 (100100 tidak) agar satu insiden tidak dihitung dua kali di modul MITRE ATT&CK Wazuh.

## 4. Wazuh (rules & decoder)

| Rule | Level | Isi |
|---|---|---|
| 100102 | 10 | `DOS_CONFIRMED` + alasan XAI di deskripsi + MITRE T1499.002 |
| 100103 | 10 | `AUTO_BLOCK` + durasi blokir di deskripsi |
| 100121 | 5 | `DOS_CONFIRM_HELD` (gerbang bukti trafik) + alasan ML |
| 100122 | 5 | `OFFENDER_RESET` |
| 100126 | 12 | anak 100103: pelaku berulang, blokir dinaikkan (`escalated = true`) |
| 100127 | 13 | korelasi: ≥ 3 DoS terkonfirmasi dari IP sama dalam 1 jam (serangan putus-sambung), MITRE T1499.002 |

Decoder: sibling baru `xai_top=(\S+)`. Diverifikasi dengan `wazuh-logtest` memakai event nyata dari uji sandbox (termasuk korelasi 100127 dan IP `unknown` yang tidak dikorelasikan) sebelum manager di-restart.

## 5. Tampilan

- **Telegram**: alert berisi "🧠 Alasan deteksi (XAI · SHAP)", keyakinan P(DoS) RF/XGB, dan baris MITRE; pesan Auto Block menyebut durasi, pelanggaran ke-n, durasi berikutnya, dan D3FEND.
- **Dashboard Wazuh v3** (`wazuh/dashboard-v3/`): panel baru **Analisis ancaman** (porsi kontribusi SHAP per fitur untuk insiden terakhir, hitungan T0814/T1499.002/D3-ITF, tangga blokir + jumlah 100126/100122/100121); kartu IPS menampilkan durasi + pelanggaran ke-n; log insiden & timeline memuat alasan XAI, durasi blokir, `OFFENDER_RESET`, dan blokir berulang (oranye). Pasang dengan `deploy_remote.py` (backup + rollback otomatis), **bukan** `deploy/scripts/import_dashboard.sh` (versi lama).
- **Dashboard web Pi** (`/garda/dashboard`): kolom detail event memuat alasan XAI, MITRE, durasi + pelanggaran.

## 6. Pengujian

| Uji | Isi | Hasil |
|---|---|---|
| `tests/test_xai.py` | RF vs referensi rekursif & `shap` 0.54.1, XGB vs `shap`, aditivitas, batch = per sampel, kasus WiFi lambat | lulus (laptop + Pi) |
| `tests/test_offenders.py` | tangga, jendela 24 jam, persistensi, file rusak, reset | lulus |
| `tests/test_ips_ladder.py` | IPS asli dengan nft tiruan: 60 s → 600 s → 3600 s, perpanjangan tidak dihitung, IGNORE, nft gagal, ablasi "60" | lulus |
| `tests/test_gate.py`, `tests/test_obs.py` | gerbang bukti trafik + observability (XAI/MITRE/tangga/reset/audit, tanpa null) | lulus |
| `tests/test_telegram_format.py` | format pesan baru + kompatibilitas event lama | lulus |
| `tests/test_watchdog_extend.py` | watchdog asli dengan counter nft tiruan: serangan terus-menerus tetap diperpanjang, lonjakan 1 sampel diabaikan, pola run 22-12 tidak lagi memperpanjang, ablasi `=1` | lulus |
| `tests/test_phase_split.py` | pemisah fase dengan data buatan (2 run, jalur ambang + memori pelaku, retransmisi, data lama tanpa `block_active`, folder keluaran aman) | lulus |
| `tests/test_repeat_runs.py` | `garda-repeat-runs` dengan Pi tiruan (noise ML, retransmisi, sisa koneksi, blokir 600 dtk, reset ditolak, Ctrl+C saat menunggu/serangan, `--sah`, `--audit` = hasil batch) dan aturan sah pada pola 9 run 22-12-2026 | lulus |
| `tests/test_batch_audit.py` | audit batch dengan data buatan (K reset di tengah serangan, noise ML sebelum trafik, pemulihan terputus, request sesudah blokir, pilot tanpa log, alarm palsu antar-run, CI t/Wilson, xlsx valid, masukan tidak berubah) | lulus (laptop + Pi) |
| `tests/test_server_e2e.py` | server.py utuh di sandbox Pi (model asli, nft tiruan, semua jalur tulis ke folder sementara): XAI, MITRE, tangga, `/setlabel`, `/status`, keamanan `/ips/reset` (401/403/409), kolom CSV tidak berubah | lulus |

Data riset (`events.jsonl`, telemetri, CSV, `ids_alerts.log`) tidak disentuh oleh uji.

## 7. Analisis data: pemisah fase serangan

`dos_attack.py` memberi label `dos` selama seluruh run (80 detik), padahal setelah Auto Block trafik serangan dibuang di Pi dan ESP32 kembali normal. Pada run 22-12-2026, 77 % dan 91 % baris berlabel `dos` direkam saat blokir aktif (median packet rate 1,8 pps = normal). Kalau label mentah dipakai, recall per sampel tampak 37,5 %, padahal pada sampel sebelum blokir 92,5 % (37/40; yang lolos hanya sampel < 0,5 detik pertama).

`analysis/garda_phase_split.py` (hanya membaca, library standar) menambahkan kolom fase tanpa mengubah label mentah:

| Fase | Arti | `use_for` |
|---|---|---|
| `normal` | label normal, tanpa blokir | `ml_normal` |
| `attack_pre_mitigation` | label dos, blokir belum aktif | `ml_attack` |
| `attack_mitigated` | label dos, blokir aktif | `ips_only` |
| `post_attack_blocked` | serangan berhenti, blokir masih aktif | `ips_only` |

Status blokir diambil dari field telemetri `block_active`; untuk data lama tanpa field itu dipakai interval event `AUTO_BLOCK` → `BLOCK_EXPIRED`/`UNBLOCK_APPLIED`. Keluaran di folder baru: `phase_rows.csv`, `dataset_with_phase.csv` (CSV asli + fase, dicocokkan lewat `timestamp_unix`), `runs_summary.json` dan `runs_summary.md` (waktu deteksi/blokir per run, jalur blokir ambang vs memori pelaku, recall sebelum blokir vs label mentah, FPR normal, lonjakan setelah serangan).

```bash
python3 analysis/garda_phase_split.py --date 2026-12-22 \
    --csv ~/ids_server/dataset_realtime_log.csv --runs-dir ~/ids_server/runs --out ~/garda-analysis/2026-12-22
```

Untuk data latih kelas serangan yang penuh 80 detik, rekam run dengan IPS dimatikan (`GARDA_IPS_ENABLED=0`) atau gunakan IGNORE.

Bila run berikutnya dimulai saat blokir run sebelumnya masih aktif, perpanjangan blokir dan paket dibuang setelah run berikutnya mulai dihitung untuk run berikutnya (bukan sebagai retransmisi run sebelumnya), dan ringkasan memberi catatan.

### Mengulang run dari kondisi awal yang sama: `garda-repeat-runs`

Pada 22-12-2026 hanya 3 dari 9 run yang bersih: run lain dimulai saat IP penguji masih diblokir (tidak ada deteksi), tanpa reset (blokir ke-2 600 detik lewat memori pelaku), atau tepat saat retransmisi TCP run sebelumnya sampai ke ESP32 (K=1 saat mulai). `deploy/scripts/garda-repeat-runs` (dipasang di `/usr/local/bin`) mengulang run secara otomatis:

1. Tunggu tenang selama `--quiet` detik berturut-turut (bawaan 60) dan minimal `--gap` detik sejak serangan sebelumnya (bawaan 120): tidak ada kasus IDS aktif, label `normal`, tidak ada blokir (telemetri + set nft), tidak ada trafik penguji (semua sampel telemetri diperiksa, bukan hanya yang terakhir), dan tidak ada sisa koneksi TCP penguji ke ESP32 di namespace `ids-attacker` (selain TIME-WAIT). Noise ML membuat IDS sesekali `UNDER MONITORING` dengan K=1 tanpa serangan (~14 % sampel), jadi kondisi itu tidak dianggap tidak tenang.
2. `garda-reset-ips` (diulang bila ditolak, bawaan 6x tiap 10 detik). Tidak menyerang bila reset gagal, riwayat pelanggaran tidak 0, atau blokir berikutnya bukan `--expect-block` (60) detik.
3. Mulai tepat saat IDS `NORMAL` dengan K=0, lalu jalankan `dos_attack.py --yes` dengan parameter bawaan (argumen setelah `--` diteruskan).
4. Nilai run dan tulis satu baris ke `summary.csv`. Ctrl+C saat menunggu: berhenti tanpa menyerang. Ctrl+C saat serangan: `dos_attack.py` berhenti dengan rapi (label kembali `normal`), run dicatat tidak sah, batch selesai.

Run **sah** bila semua terpenuhi: serangan penuh (≥ durasi − 2 detik) dengan label otomatis; saat mulai tidak ada kasus IDS aktif, tidak ada blokir, tidak ada paket penguji yang sampai ke ESP32 dalam 10 detik terakhir dan tidak ada paket penguji sama sekali dalam 5 detik terakhir; K tidak "curi start" (K>0 saat mulai boleh asal kembali 0 sebelum konfirmasi); ada `DOS_CONFIRMED` dan `AUTO_BLOCK` pelanggaran ke-1, 60 detik, lewat jalur ambang (`ips_counter` ≥ 20); tidak ada reset, unblock, IGNORE/override, atau restart server selama run. Aturan yang sama dipakai `--audit` untuk run lama.

```bash
sudo garda-repeat-runs                       # 10 run (~4-5 menit per run)
sudo garda-repeat-runs --sah 10 --runs 15    # ulangi sampai 10 run sah, maksimal 15
sudo garda-repeat-runs --check               # cek kondisi sekarang saja
garda-repeat-runs --audit --date 2026-12-22 --out ~/garda-analysis/audit-2026-12-22.csv
```

Skrip tidak mengubah layanan, nftables, atau konfigurasi; ia hanya membaca status/log dan memanggil `garda-reset-ips` serta `dos_attack.py`, sama seperti langkah manual. Pada 22-12-2026 pukul 10:31 aturan perpanjangan 2 sampel mulai berlaku: durasi blokir run sebelum jam itu (run 10:01) tidak sebanding dengan run sesudahnya, sedangkan waktu deteksi dan Auto Block tetap sebanding.

### Audit satu batch: `analysis/garda_batch_audit.py`

Setelah batch `garda-repeat-runs` selesai, `analysis/garda_batch_audit.py` (hanya membaca, library standar) menggabungkan `summary.csv`, log `dos_attack.py` per run, `runs/<id>.json`, `events.jsonl`, telemetri, `phase_rows.csv` dan (opsional) alert Wazuh. Keluarannya: tabel per run (waktu konfirmasi, Telegram, blokir, pemulihan, durasi blokir, request penyerang sebelum/sesudah blokir, CPU ESP32, kelengkapan telemetri, alert Wazuh/MITRE), statistik rata-rata, SD, median, min-maks dan CI 95 % (t) untuk run sah, semua run, dan pilot, recall/FPR per sampel per model beserta pembanding `packet_rate > 5`, serta alarm palsu tingkat sistem antar-run. Opsi `--xlsx` menulis semuanya ke satu file Excel.

```bash
python3 analysis/garda_phase_split.py --since 2026-12-22T11:15 --until 2026-12-22T12:21 \
    --csv ~/ids_server/dataset_realtime_log.csv --runs-dir ~/ids_server/runs --out ~/garda-analysis/batch-X
python3 analysis/garda_batch_audit.py --batch-dir ~/ids_server/batches/<waktu> \
    --events /var/log/garda-iot/events.jsonl --telemetry /var/log/garda-iot/telemetry.jsonl \
    --phase-rows ~/garda-analysis/batch-X/phase_rows.csv --runs-dir ~/ids_server/runs \
    [--alerts wazuh_alerts.jsonl] [--pilot <run_id> ...] --out ~/garda-analysis/batch-X/audit --xlsx
```

Request "sebelum blokir" diambil dari baris monitor pertama yang pasti dicetak setelah `AUTO_BLOCK` (batas atas); "sesudah blokir" = total akhir dikurangi angka itu.

## 8. Rollback

- Pi: `sudo bash /var/backups/garda-fitur123-pi-<waktu>/rollback.sh`
- Wazuh rules/decoder: `sudo bash /var/backups/garda-fitur123-wazuh-<waktu>/rollback.sh`
- Dashboard: `sudo /var/backups/garda-dashboard-<waktu>/rollback.sh`
- `garda-repeat-runs`: file baru, hapus dengan `sudo rm /usr/local/bin/garda-repeat-runs`
- `garda_batch_audit.py`: alat analisis baru di `~/garda-analysis/`, hanya membaca; hapus filenya bila tidak dipakai
- Aturan perpanjangan 2 sampel: `sudo bash /var/backups/garda-extend-rule-pi-<waktu>/rollback.sh` (atau set `GARDA_BLOCK_EXTEND_SAMPLES=1` lalu restart garda-ids)
