/************************************************************
  ESP32 IDS v7.0 (v6 + DATASET v2: TANPA ANGKA ACAK)
  Perubahan dari v6.0 (semua nilai kini hasil ukur, tidak ada angka acak):
  [FIX] Jeda kirim tetap SEND_PERIOD_MS (dulu random 300-1000 ms yang
        langsung menjadi fitur interval_ms). interval_ms kini selisih waktu
        nyata antar-sampel, jadi naik hanya bila ESP32 benar-benar tertahan.
  [FIX] packet_rate tanpa "background_noise" acak 0,1-3,5. Nilainya murni
        jumlah GET /ping yang dilayani per detik.
  [NEW] WiFi tanpa mode hemat daya (modem sleep menambah RTT hingga
        ~100+ ms secara periodik, bukan karena jaringan).
  [NEW] probe_ok = jumlah probe /health yang berhasil (0-3). Bila semua
        gagal, rtt_ms = PROBE_TIMEOUT_MS (batas ukur), bukan 9999.
  [NEW] seq (nomor urut per boot) + boot (id acak per boot dari RNG
        perangkat keras) + HMAC-SHA256 di header X-GARDA-Signature.
        Pi menolak tanda tangan salah dan replay (fitur 4).
  [NEW] fw = versi firmware di setiap sampel.

  Riwayat v6.0 (v5 + NETWORK QUALITY MONITORING)
  Tambahan dari v5.0:
  [NEW] Rolling window 100 request untuk:
    - http_success_rate  : % request berhasil
    - communication_loss : % request gagal (app-level)
    - timeout_rate       : % request timeout
    - network_health     : indeks gabungan (0-100)
  Formula: 0.50 x success + 0.30 x (100-timeout) + 0.20 x (100-loss)
  [UPDATE] latency_ms -> rtt_ms (Round-Trip Time)
************************************************************/

#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"

#include <WiFi.h>
#include <WiFiClient.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include <DHT.h>
#include "mbedtls/md.h"
#include "esp_random.h"

// Kredensial Wi-Fi dan alamat jaringan disimpan di config.h (tidak ikut di-commit).
// Salin config.example.h menjadi config.h, lalu isi nilainya.
#include "config.h"

// === PIN & SENSOR ===
#define DHTPIN  4
#define DHTTYPE DHT11
DHT dht(DHTPIN, DHTTYPE);

// === WIFI ===
char ssid[] = WIFI_SSID;
char pass[] = WIFI_PASSWORD;

// === FLASK SERVER (Raspberry Pi edge server) ===
const char* FLASK_URL  = "http://" EDGE_SERVER_IP ":5000/data";
const char* HEALTH_URL = "http://" EDGE_SERVER_IP ":5000/health";
const char* DEVICE_ID  = GARDA_DEVICE_ID;

// === HTTP SERVER ESP32 ===
WebServer espServer(80);

// === KONFIGURASI PENGUKURAN ===
#define FW_VERSION        "7.0"
#define SEND_PERIOD_MS    500     // satu sampel tiap 500 ms (tetap, tanpa acak)
#define PROBE_COUNT       3
#define PROBE_DELAY_MS    25
#define PROBE_TIMEOUT_MS  1500
#define POST_TIMEOUT_MS   2000

// === PACKET RATE COUNTER ===
volatile unsigned long pingCount = 0;

// === STATE GLOBAL ===
unsigned long lastSendTime = 0;    // awal sampel sebelumnya (untuk interval_ms)
unsigned long nextSendAt   = 0;    // jadwal sampel berikutnya (laju tetap)
uint32_t      seqNo        = 0;    // nomor urut sampel sejak boot
char          bootId[9]    = "00000000";

// === RESOURCE MONITORING ===
volatile unsigned long idleCountBaseline = 0;
volatile unsigned long idleCountCurrent  = 0;
volatile bool          measuringIdle     = false;
uint32_t totalHeapSize = 0;

#define DHT_READ_EVERY  5
int   dhtCycleCounter = 0;
float lastSuhu        = 0.0f;
float lastKelembaban  = 0.0f;

// === STRUCT HASIL PENGUKURAN JARINGAN ===
// rtt_ms: Round-Trip Time diukur dari HTTP GET probe ke /health
struct NetworkState {
  unsigned long rtt_ms;
  unsigned long jitter_ms;
  int           probe_ok;   // jumlah probe yang berhasil (0..PROBE_COUNT)
  bool          valid;      // minimal 2 probe berhasil (jitter terukur)
};

// =============================================================
// [v7] HMAC-SHA256 payload (kunci dari config.h, sama dengan Pi)
// =============================================================
String hmacHex(const String& msg) {
  unsigned char out[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, (const unsigned char*)GARDA_HMAC_KEY, strlen(GARDA_HMAC_KEY));
  mbedtls_md_hmac_update(&ctx, (const unsigned char*)msg.c_str(), msg.length());
  mbedtls_md_hmac_finish(&ctx, out);
  mbedtls_md_free(&ctx);
  static const char HEXD[] = "0123456789abcdef";
  char hex[65];
  for (int i = 0; i < 32; i++) {
    hex[i * 2]     = HEXD[out[i] >> 4];
    hex[i * 2 + 1] = HEXD[out[i] & 0x0F];
  }
  hex[64] = 0;
  return String(hex);
}

// =============================================================
// [TAMBAHAN v6] ROLLING WINDOW NETWORK QUALITY
// Ring buffer 100 request: 0=fail, 1=success, 2=timeout
// =============================================================
#define NET_WINDOW 100
static uint8_t netResults[NET_WINDOW];
static int     netHead  = 0;
static int     netCount = 0;

void netRecord(uint8_t result) {
  netResults[netHead] = result;
  netHead = (netHead + 1) % NET_WINDOW;
  if (netCount < NET_WINDOW) netCount++;
}

void calcNetQuality(float &successRate, float &commLoss,
                    float &timeoutRate, float &networkHealth) {
  if (netCount == 0) {
    successRate = 100.0f; commLoss = 0.0f;
    timeoutRate = 0.0f;   networkHealth = 100.0f;
    return;
  }
  int wins = 0, timeouts = 0;
  for (int i = 0; i < netCount; i++) {
    if (netResults[i] == 1) wins++;
    if (netResults[i] == 2) timeouts++;
  }
  float total   = (float)netCount;
  successRate   = roundf((wins / total) * 100.0f * 10.0f) / 10.0f;
  commLoss      = roundf(((netCount - wins) / total) * 100.0f * 10.0f) / 10.0f;
  timeoutRate   = roundf((timeouts / total) * 100.0f * 10.0f) / 10.0f;
  float health  = 0.50f * successRate
                + 0.30f * (100.0f - timeoutRate)
                + 0.20f * (100.0f - commLoss);
  if (health < 0.0f)   health = 0.0f;
  if (health > 100.0f) health = 100.0f;
  networkHealth = roundf(health * 10.0f) / 10.0f;
}
// =============================================================

// === HANDLER /ping ===
void handlePing() {
  pingCount++;
  espServer.send(200, "text/plain", "pong");
}

void handleNotFound() {
  espServer.send(404, "text/plain", "Not Found");
}

// === measureNetworkState() ===
// Mengukur Round-Trip Time (RTT) dari HTTP GET probe ke endpoint /health
// RTT mencakup waktu transmisi + waktu pemrosesan server + transmisi balik
NetworkState measureNetworkState() {
  unsigned long probes[PROBE_COUNT];
  int validCount = 0;

  for (int i = 0; i < PROBE_COUNT; i++) {
    HTTPClient hc;
    hc.begin(HEALTH_URL);
    hc.setTimeout(PROBE_TIMEOUT_MS);
    unsigned long t1   = millis();
    int           code = hc.GET();
    unsigned long t2   = millis();
    hc.end();
    if (code == 200) {
      probes[validCount++] = t2 - t1;  // RTT = t_response - t_request
    }
    if (i < PROBE_COUNT - 1) {
      delay(PROBE_DELAY_MS);
    }
  }

  NetworkState result = {PROBE_TIMEOUT_MS, 0, validCount, false};
  if (validCount == 0) return result;   // semua gagal: RTT >= batas ukur

  // rtt_ms = rata-rata RTT dari probe yang valid
  unsigned long sumRTT = 0;
  for (int i = 0; i < validCount; i++) sumRTT += probes[i];
  result.rtt_ms = sumRTT / validCount;
  if (validCount < 2) return result;    // jitter butuh minimal 2 probe

  // jitter_ms = rata-rata variasi RTT antar probe berurutan
  unsigned long totalVariation = 0;
  for (int i = 1; i < validCount; i++) {
    unsigned long diff = (probes[i] > probes[i-1])
                         ? probes[i] - probes[i-1]
                         : probes[i-1] - probes[i];
    totalVariation += diff;
  }
  result.jitter_ms = totalVariation / (validCount - 1);
  result.valid     = true;
  return result;
}

// === postToFlask() ===
// Percobaan ulang mengirim payload + tanda tangan yang SAMA (seq sama), jadi
// Pi menganggapnya duplikat bila percobaan pertama sebenarnya sudah diterima.
bool postToFlask(const String& payload, bool &isTimeout) {
  isTimeout = false;
  const String sig = hmacHex(payload);

  // Percobaan pertama
  {
    HTTPClient http;
    http.begin(FLASK_URL);
    http.addHeader("Content-Type", "application/json");
    http.addHeader("X-GARDA-Signature", sig);
    http.setTimeout(POST_TIMEOUT_MS);
    unsigned long t0   = millis();
    int           code = http.POST(payload);
    unsigned long dt   = millis() - t0;
    http.end();
    if (code == 200) return true;
    if (dt >= POST_TIMEOUT_MS) isTimeout = true;
  }

  // Retry 1x
  delay(100);
  {
    HTTPClient http;
    http.begin(FLASK_URL);
    http.addHeader("Content-Type", "application/json");
    http.addHeader("X-GARDA-Signature", sig);
    http.setTimeout(POST_TIMEOUT_MS);
    unsigned long t0   = millis();
    int           code = http.POST(payload);
    unsigned long dt   = millis() - t0;
    http.end();
    if (code == 200) return true;
    if (dt >= POST_TIMEOUT_MS) isTimeout = true;
  }
  return false;
}

// === kirimKeFlask() ===
void kirimKeFlask() {
  unsigned long now         = millis();
  unsigned long interval_ms = (lastSendTime == 0) ? 0 : (now - lastSendTime);
  lastSendTime = now;

  // Baca DHT11 setiap DHT_READ_EVERY siklus
  dhtCycleCounter++;
  if (dhtCycleCounter >= DHT_READ_EVERY) {
    float s = dht.readTemperature();
    float h = dht.readHumidity();
    if (!isnan(s)) lastSuhu       = s;
    if (!isnan(h)) lastKelembaban = h;
    dhtCycleCounter = 0;
  }

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[WiFi] Putus, skip siklus ini.");
    pingCount = 0;
    return;
  }

  NetworkState ns    = measureNetworkState();
  unsigned long rtt_ms     = ns.rtt_ms;     // PROBE_TIMEOUT_MS bila semua probe gagal
  unsigned long jitter_ms  = ns.jitter_ms;  // 0 bila < 2 probe berhasil (lihat probe_ok)

  // Hitung packet rate: GET /ping yang dilayani per detik (tanpa angka acak)
  float packet_rate = 0.0f;
  if (interval_ms > 0) {
    packet_rate = ((float)pingCount / interval_ms) * 1000.0f;
  }
  pingCount = 0;
  seqNo++;

  // Resource monitoring
  uint32_t freeHeap  = ESP.getFreeHeap();
  float heapUsagePct = 0.0f;
  if (totalHeapSize > 0) {
    heapUsagePct = (1.0f - ((float)freeHeap / (float)totalHeapSize)) * 100.0f;
  }
  float cpuLoadPct = 0.0f;
  if (idleCountBaseline > 0 && idleCountCurrent <= idleCountBaseline) {
    float idleRatio = (float)idleCountCurrent / (float)idleCountBaseline;
    cpuLoadPct = (1.0f - idleRatio) * 100.0f;
    if (cpuLoadPct < 0.0f)   cpuLoadPct = 0.0f;
    if (cpuLoadPct > 100.0f) cpuLoadPct = 100.0f;
  }

  // Hitung network quality SEBELUM POST
  float nq_success = 0.0f, nq_loss = 0.0f, nq_timeout = 0.0f, nq_health = 0.0f;
  calcNetQuality(nq_success, nq_loss, nq_timeout, nq_health);

  // JSON payload
  JsonDocument doc;
  doc["device_id"]   = DEVICE_ID;
  doc["fw"]          = FW_VERSION;
  doc["boot"]        = bootId;
  doc["seq"]         = seqNo;
  doc["suhu"]        = lastSuhu;
  doc["kelembaban"]  = lastKelembaban;
  doc["timestamp"]   = now;
  doc["interval_ms"] = interval_ms;
  doc["rtt_ms"]      = rtt_ms;      // Round-Trip Time (ms)
  doc["jitter_ms"]   = jitter_ms;
  doc["probe_ok"]    = ns.probe_ok;
  doc["packet_rate"] = round(packet_rate * 100.0f) / 100.0f;
  doc["free_heap"]   = freeHeap;
  doc["heap_usage"]  = round(heapUsagePct * 10.0f) / 10.0f;
  doc["cpu_load"]    = round(cpuLoadPct   * 10.0f) / 10.0f;
  doc["http_success_rate"]  = nq_success;
  doc["communication_loss"] = nq_loss;
  doc["timeout_rate"]       = nq_timeout;
  doc["network_health"]     = nq_health;

  String payload;
  serializeJson(doc, payload);

  // Kirim dan catat hasilnya ke ring buffer
  bool isTimeout = false;
  bool postOK    = postToFlask(payload, isTimeout);
  if (postOK)         netRecord(1);
  else if (isTimeout) netRecord(2);
  else                netRecord(0);

  // Log Serial
  if (postOK) {
    Serial.printf(
      "[OK] #%lu interval: %lu ms | rtt: %lu ms (%d/3) | jitter: %lu ms | pps: %.1f | heap: %.1f%% | cpu: %.1f%% | succ: %.1f%% | health: %.1f%%\n",
      (unsigned long)seqNo, interval_ms, rtt_ms, ns.probe_ok, jitter_ms, packet_rate, heapUsagePct, cpuLoadPct,
      nq_success, nq_health
    );
  } else {
    Serial.printf(
      "[FAIL] #%lu interval: %lu ms | rtt: %lu ms | pps: %.1f | heap: %.1f%% | succ: %.1f%% | health: %.1f%%\n",
      (unsigned long)seqNo, interval_ms, rtt_ms, packet_rate, heapUsagePct,
      nq_success, nq_health
    );
  }
}

// === SETUP ===
void setup() {
  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);

  Serial.begin(115200);
  delay(500);

  dht.begin();

  // Id boot dari RNG perangkat keras: Pi memakai (boot, seq) untuk menolak replay.
  snprintf(bootId, sizeof(bootId), "%08lx", (unsigned long)esp_random());

  Serial.println("\n====================================");
  Serial.println("  ESP32 IDS v" FW_VERSION " (DATASET v2, TANPA ACAK)");
  Serial.println("====================================");
  Serial.printf("Boot id: %s | periode: %d ms\n", bootId, SEND_PERIOD_MS);
  Serial.printf("Flask  : %s\n", FLASK_URL);
  Serial.printf("Health : %s\n", HEALTH_URL);
  Serial.println("------------------------------------");

  Serial.printf("WiFi   : Connecting to %s ...\n", ssid);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);          // tanpa modem sleep: RTT tidak melonjak berkala
  WiFi.setAutoReconnect(true);
  WiFi.begin(ssid, pass);

  IPAddress local_IP(ESP32_STATIC_IP);
  IPAddress gateway(ESP32_GATEWAY);
  IPAddress subnet(ESP32_SUBNET);
  IPAddress primaryDNS(ESP32_DNS1);
  IPAddress secondaryDNS(ESP32_DNS2);
  if (!WiFi.config(local_IP, gateway, subnet, primaryDNS, secondaryDNS)) {
    Serial.println("Static IP Failed");
  }

  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 30) {
    delay(500);
    Serial.print(".");
    attempts++;
  }
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("\n[ERROR] Gagal konek WiFi! Restart...");
    delay(3000);
    ESP.restart();
  }

  Serial.printf("\nESP32 IP : %s\n", WiFi.localIP().toString().c_str());
  Serial.println("WiFi     : Connected");

  espServer.on("/ping", HTTP_GET, handlePing);
  espServer.onNotFound(handleNotFound);
  espServer.begin();
  Serial.println("WebServer: Ready at /ping (DoS target)");
  Serial.println("====================================\n");

  delay(2000);
  lastSuhu       = dht.readTemperature();
  lastKelembaban = dht.readHumidity();
  if (isnan(lastSuhu))       lastSuhu       = 0.0f;
  if (isnan(lastKelembaban)) lastKelembaban = 0.0f;

  lastSendTime = 0;
  nextSendAt   = millis() + SEND_PERIOD_MS;

  // Init ring buffer network quality
  memset(netResults, 1, sizeof(netResults));
  netHead  = 0;
  netCount = 0;

  // Resource baseline
  totalHeapSize = ESP.getHeapSize();
  Serial.printf("Total Heap   : %u bytes\n", totalHeapSize);
  Serial.printf("Free Heap    : %u bytes\n", ESP.getFreeHeap());
  Serial.println("Mengukur CPU baseline (500ms)...");
  unsigned long baselineStart = millis();
  unsigned long baselineCount = 0;
  while (millis() - baselineStart < 500) {
    espServer.handleClient();
    baselineCount++;
  }
  idleCountBaseline = baselineCount / 5;
  if (idleCountBaseline == 0) idleCountBaseline = 1;
  Serial.printf("CPU Baseline : %lu iter/100ms\n", idleCountBaseline);
  Serial.println("====================================\n");
}

// === LOOP ===
static unsigned long idleWindowStart = 0;
static unsigned long idleCounter     = 0;

void loop() {
  espServer.handleClient();

  idleCounter++;
  unsigned long nowMs = millis();
  if (nowMs - idleWindowStart >= 100) {
    idleCountCurrent = idleCounter;
    idleCounter      = 0;
    idleWindowStart  = nowMs;
  }

  // Laju tetap: jadwal maju SEND_PERIOD_MS per sampel. Bila tertinggal lebih
  // dari satu periode (ESP32 tertahan, mis. saat diserang), jadwal disetel
  // ulang dari sekarang supaya tidak mengirim beruntun untuk "mengejar".
  if ((long)(nowMs - nextSendAt) >= 0) {
    nextSendAt += SEND_PERIOD_MS;
    if ((long)(nowMs - nextSendAt) >= 0) nextSendAt = nowMs + SEND_PERIOD_MS;
    kirimKeFlask();
  }
}
