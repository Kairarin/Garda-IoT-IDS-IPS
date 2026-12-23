# Dataset v2: firmware v7 + Raspberry Pi sebagai gateway

Tujuan: semua nilai telemetri hasil ukur (tanpa angka acak) dan semua lalu
lintas ke ESP32 melewati Pi sehingga bisa dihitung di satu titik.

```
router rumah ── kabel LAN ── eth0 [Raspberry Pi] wlan0 ── AP "GARDA-EDGE" ── ESP32
                192.168.1.19                   10.77.0.1                 10.77.0.76
```

| Bagian | Isi |
|---|---|
| Firmware v7 | periode tetap 500 ms, tanpa `random()`, WiFi tanpa hemat daya, `boot` + `seq` + HMAC-SHA256 |
| Server | menolak tanda tangan salah (401), replay (409), sampel tanpa seq (400); duplikat tidak dicatat dua kali |
| `inet garda_gw` | hanya menghitung (SYN, koneksi baru, flow, sumber); prioritas sebelum IPS membuang paket |
| CSV | `dataset_v2_realtime_log.csv` (skema baru); file v1 tidak disentuh |

## Pasang di Pi

Rahasia dibuat di luar repo: `secrets/telemetry.key` (64 hex, sama dengan
`GARDA_HMAC_KEY` di `config.h`) dan `secrets/ap.psk` (sama dengan `WIFI_PASSWORD`).

1. `sudo bash deploy/scripts/deploy_dataset_v2_pi.sh <repo>`: server + alat, jaringan
   belum berubah, firmware lama tetap diterima. Backup dan rollback otomatis bila tidak sehat.
2. Colok kabel LAN Pi ke router, lalu `sudo garda-ap check` dan `sudo garda-ap apply`.
   Kunci HMAC baru berlaku di sini. Bila tidak ada `sudo garda-ap confirm` dalam
   15 menit, jaringan, `garda.env`, dan kunci kembali seperti semula.
3. Flash firmware v7, lalu `garda-cek-data 30`.
4. Rekam normal: `sudo systemctl enable --now garda-benign garda-netem` dan
   `garda-session set normal-<nama>`.

Kembali ke topologi lama: `sudo garda-ap rollback`, lalu flash firmware lama.
Perintah jaringan/serangan uji tetap hanya untuk testbed sendiri.
