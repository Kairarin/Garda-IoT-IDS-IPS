# GARDA-IoT · Fase 1 (perbaikan sistem live)

Dokumen ini menjelaskan apa yang berubah di Fase 1, cara memasangnya di
Raspberry Pi dan Wazuh Manager, cara menguji, dan cara kembali ke versi lama.

Topologi **tidak berubah**: ESP32 → Raspberry Pi (server.py) → Wazuh.
Firmware ESP32 **tidak diubah**. Penyerang tetap namespace `ids-attacker`
(10.200.0.2) di Raspberry Pi.

## 1. Ringkasan perubahan

| Temuan audit | Perbaikan |
|---|---|
| L2 dataset berlabel "normal" semua | `dos_attack.py` v9 memanggil `/setlabel dos` saat mulai dan `normal` saat selesai (juga saat CTRL+C), dengan `run_id` dan skenario. Setiap pergantian label tercatat sebagai event `LABEL_CHANGED`. |
| L3 IP penyerang sering `unknown` | Atribusi dari lalu lintas nyata: counter nftables `garda_observe` menghitung paket namespace penguji → ESP32. Field `attribution` (`flow` / `registration` / `none`) tercatat di setiap sampel telemetri. |
| Celah IPS (blokir lepas saat serangan berlanjut, serangan putus-sambung) | Watchdog membaca counter `garda_drop`; selama penyerang masih mengirim, blokir diperpanjang (event `BLOCK_EXTENDED`). Pelaku berulang diblokir setelah 1 sampel (bukan 20). Pasang/perpanjang blokir dalam satu transaksi nft (tanpa jeda). |
| L4 Telegram hanya 68% terkirim | Controller Telegram menjadi pengirim utama, membaca event langsung dari Pi (tidak bergantung Wazuh/laptop). Outbox di disk + retry. Tetap kirim walau IP belum dikenali. Pesan lanjutan: Auto Block, blokir diperpanjang, blokir berakhir, pulih. Active Response Wazuh menjadi cadangan saja (tanpa pesan ganda). |
| L5 ngrok membuka dashboard ke internet | Dashboard/API menolak permintaan lewat proxy/tunnel dan loopback. ngrok tidak dimatikan otomatis (bisa jadi jalur SSH); matikan dengan `GARDA_STOP_NGROK=1` saat berada di LAN. |
| L6 skrip serangan memakai token yang sama dengan IGNORE | Token operator terpisah (`/etc/garda-iot/operator.token`). Skrip serangan tidak bisa lagi memanggil `/ignore`. |
| L7 token bot di `/usr/local/bin/ids_alert.sh` | Skrip lama dipindah ke folder backup (izin 600). **Tetap ganti token bot di BotFather.** |
| L8 `/var/log/ids_alerts.log` mode 666 | Menjadi 640. |
| L9 setelah reboot semuanya hilang | `garda-net.service` (namespace + nftables saat boot) dan `garda-ids.service` (server otomatis jalan, restart bila crash). |
| L12 Wazuh manager gagal start, RAM kecil | Timeout start 5 menit, swap 2 GB, vulnerability detection dimatikan. |
| L13 decoder & rules | Decoder memakai sibling decoder (field tidak hilang), rules JSON dibatasi ke event GARDA, telemetri diindeks (rule 100151) untuk dashboard real-time, level ganda diperbaiki, reporter kesehatan tidak bisa menggantung, enrollment memakai password. |
| Dashboard | Dashboard Pi: refresh 3 detik, KPI Telegram, blokir diperpanjang, lalu lintas penguji, label aktif, status controller. Dashboard Wazuh baru: "GARDA-IoT · SOC near real-time" (refresh 5 detik). Terminal: panel IPS RESPONSE dan ALERT & DATASET, panel Network Quality kini berisi data asli. |

Semua nilai bisa diatur di `/etc/garda-iot/garda.env`. Default sama dengan
testbed (K=10, R=5, IPS 20, blokir 60 detik), jadi perilaku deteksi tidak
berubah kecuali yang tertulis di atas.

## 2. Memasang di Raspberry Pi

```bash
cd ~ && git clone -b fase1-perbaikan https://github.com/Kairarin/Garda-IoT-IDS-IPS.git garda-fase1
cd ~/garda-fase1
sudo bash deploy/install_pi.sh --check   # hanya memeriksa, tidak mengubah apa pun
sudo bash deploy/install_pi.sh           # pasang (backup otomatis)
```

Installer akan menghentikan server yang sedang berjalan manual lalu
menjalankannya sebagai service. Bila server tidak sehat setelah dipasang,
installer **mengembalikan semuanya otomatis**.

- Tampilan terminal live: `garda-monitor`
- Dashboard web: `http://192.168.1.19:5000/garda/dashboard`
- Status: `systemctl status garda-ids telegram-webhook garda-net`

## 3. Memasang di Wazuh Manager

```bash
git clone -b fase1-perbaikan https://github.com/Kairarin/Garda-IoT-IDS-IPS.git garda-fase1
cd garda-fase1
sudo bash deploy/install_wazuh.sh --check   # uji rules dengan wazuh-logtest saja
sudo bash deploy/install_wazuh.sh           # pasang (minta password admin dashboard untuk impor)
```

Dashboard: menu Wazuh → Dashboards → **GARDA-IoT · SOC near real-time**.
Isi: status terakhir, grafik interval/RTT/jitter/packet rate (titik merah saat
serangan), jumlah event (DoS, auto block, IGNORE, Telegram), catatan insiden
lengkap (waktu, case_id, IP, aksi), dan telemetri mentah.

## 4. Menguji

```bash
cd ~/ids_server
# serangan biasa 80 detik (label otomatis dos -> normal)
sudo ip netns exec ids-attacker ./venv/bin/python dos_attack.py
# serangan putus-sambung: 15 detik serang, 10 detik jeda, total 2 menit
sudo ip netns exec ids-attacker ./venv/bin/python dos_attack.py --pulse 15:10 --duration 120
# serangan ringan
sudo ip netns exec ids-attacker ./venv/bin/python dos_attack.py --threads 3 --scenario low-rate
```

(Sesuaikan `./venv/bin/python` dengan Python yang dipakai server; installer
mencetak perintah yang tepat.)

Hasil uji di sandbox (namespace + nftables asli, ESP32 tiruan, Telegram
tiruan): alert Telegram terkirim 0,5–1 detik setelah DoS terkonfirmasi, tetap
terkirim setelah 2 kali gagal (retry), blokir tetap aktif sepanjang serangan
putus-sambung, IGNORE dari Telegram melepas blokir, dan token skrip serangan
ditolak di `/ignore`.

## 5. Kembali ke versi lama (rollback)

Installer mencetak perintah rollback di akhir, contohnya:

```bash
sudo bash /var/backups/garda-fase1-20261221-090000/rollback.sh          # Raspberry Pi
sudo bash /var/backups/garda-wazuh-fase1-20261221-090000/rollback.sh    # Wazuh
```

Rollback Pi mengembalikan semua file lama dan mencetak perintah untuk
menjalankan server secara manual seperti sebelumnya.

## 6. Batasan yang masih ada (untuk paper)

- Raspberry Pi bukan gateway LAN, jadi IPS hanya bisa memblokir penyerang
  dari namespace penguji. Penyerang lain di LAN (mis. laptop) terdeteksi
  tetapi tidak bisa diblokir (temuan L1). Perlu Fase 2 (Pi sebagai gateway
  atau blokir di router).
- Model RF/XGB masih model lama: sekitar 20% sampel normal ditandai DoS.
  Dataset berlabel benar dari Fase 1 dipakai untuk melatih ulang dan untuk
  uji K/R (sweep).
- Telemetri ESP32 belum ditandatangani. Server sudah mendukung HMAC
  (`GARDA_TELEMETRY_KEY`) dan daftar IP sumber (`GARDA_DATA_ALLOWED_IPS`),
  tinggal firmware diperbarui.
