// ============================================================
//  GARDA-IoT · konfigurasi firmware ESP32 (v7)
//  1. Salin file ini menjadi config.h (di folder yang sama).
//  2. Isi kredensial Wi-Fi dan alamat jaringan lab Anda.
//  config.h sudah masuk .gitignore sehingga tidak ikut ter-push.
//
//  Topologi v7 (dataset v2): Raspberry Pi menjadi access point khusus ESP32
//  (wlan0, mis. 10.77.0.1/24) dan tersambung ke router lewat kabel LAN (eth0).
//  Semua lalu lintas ke ESP32 melewati Pi, sehingga Pi bisa mengukurnya.
// ============================================================
#pragma once

// --- Wi-Fi (2.4 GHz): access point GARDA di Raspberry Pi ---
#define WIFI_SSID      "GARDA-EDGE"
#define WIFI_PASSWORD  "YOUR_AP_PASSWORD"

// --- Edge server (IP Raspberry Pi 5 di sisi access point) ---
#define EDGE_SERVER_IP "10.77.0.1"

// --- Identitas perangkat (muncul di dashboard, CSV, dan alert) ---
#define GARDA_DEVICE_ID "ESP32-IDS-01"

// --- Kunci HMAC telemetri (sama persis dengan isi /etc/garda-iot/telemetry.key di Pi) ---
#define GARDA_HMAC_KEY "ISI_64_KARAKTER_HEX"

// --- IP statis ESP32 (pisahkan dengan koma) ---
// Nilai ESP32_STATIC_IP harus sama dengan GARDA_ESP32_IP di garda.env.
#define ESP32_STATIC_IP  10,77,0,76
#define ESP32_GATEWAY    10,77,0,1
#define ESP32_SUBNET     255,255,255,0
#define ESP32_DNS1       10,77,0,1
#define ESP32_DNS2       1,1,1,1
