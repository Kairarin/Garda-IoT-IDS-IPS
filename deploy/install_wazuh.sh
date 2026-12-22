#!/usr/bin/env bash
# =====================================================================
#  GARDA-IoT · Fase 1 · installer Wazuh Manager (aman, dengan backup)
# ---------------------------------------------------------------------
#  Jalankan dari folder repo di VM Wazuh:
#     sudo bash deploy/install_wazuh.sh            # pasang
#     sudo bash deploy/install_wazuh.sh --check    # hanya uji rules, tidak mengubah apa pun
#
#  Yang dilakukan:
#   1. Backup ke /var/backups/garda-wazuh-fase1-<waktu>/ + rollback.sh
#   2. Decoder & rules baru (perbaikan field hilang, telemetri ikut diindeks)
#      -> diuji dengan wazuh-logtest SEBELUM manager di-restart.
#   3. ossec.conf: matikan vulnerability-detection (feed rusak, makan RAM),
#      enrollment agent wajib password.
#   4. systemd: batas waktu start manager/indexer 5 menit (VM lambat).
#   5. Swap 2 GB bila belum ada (VM 3,3 GB tanpa swap).
#   6. Reporter kesehatan manager baru (tidak bisa menggantung).
#   7. Impor dashboard "GARDA-IoT · SOC near real-time" (opsional, minta
#      password admin dashboard; tekan Enter untuk lewati).
#   8. Jika manager gagal start, ROLLBACK OTOMATIS.
# =====================================================================
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
TS="$(date +%Y%m%d-%H%M%S)"
BACKUP="/var/backups/garda-wazuh-fase1-$TS"
OSSEC=/var/ossec
CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

say()  { printf '\033[96m[GARDA]\033[0m %s\n' "$*"; }
ok()   { printf '\033[92m[ OK ]\033[0m %s\n' "$*"; }
warn() { printf '\033[93m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[91m[GAGAL]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Jalankan dengan sudo"
[ -x "$OSSEC/bin/wazuh-logtest" ] || die "Wazuh manager tidak ditemukan di $OSSEC"

RULES_SRC="$REPO/wazuh/manager/rules/ids_rules.xml"
DEC_SRC="$REPO/wazuh/manager/decoders/ids_decoder.xml"

# ---------- uji rules dengan wazuh-logtest ----------
# Menulis sementara file baru, menjalankan logtest, lalu (jika --check)
# mengembalikan file lama. Manager TIDAK di-restart selama pengujian.
logtest_case() {  # logtest_case "<baris log>" "<pola yang wajib ada di output>"
  local out
  out="$(printf '%s\n' "$1" | timeout 60 "$OSSEC/bin/wazuh-logtest" 2>&1 || true)"
  if ! grep -q -- "$2" <<<"$out"; then
    echo "$out" | tail -25
    return 1
  fi
}
run_logtests() {
  # Format sama dengan server.py (tanpa zona waktu); dengan zona waktu Wazuh
  # memotong header dan decoder tidak cocok.
  local now; now="$(date +%Y-%m-%dT%H:%M:%S)"
  logtest_case "$now CONFIRMED_DOS_ATTACK src_ip=10.200.0.2 rtt_ms=350 cpu_load=12.0 device=ESP32-IDS-01 case_id=GARDA-20261221-000001" "id: '100100'" || return 1
  logtest_case "$now CONFIRMED_DOS_ATTACK src_ip=10.200.0.2 rtt_ms=350 cpu_load=12.0 device=ESP32-IDS-01" "srcip: '10.200.0.2'" || return 1
  logtest_case '{"producer":"garda-iot","schema_version":2,"timestamp":"2026-12-21T12:00:00.000+07:00","event_type":"security_event","event_name":"DOS_CONFIRMED","case_id":"GARDA-20261221-000001","src_ip":"10.200.0.2","rtt_ms":350}' "id: '100102'" || return 1
  logtest_case '{"producer":"garda-iot","schema_version":2,"timestamp":"2026-12-21T12:00:00.000+07:00","event_type":"security_event","event_name":"BLOCK_EXTENDED","case_id":"GARDA-20261221-000001","src_ip":"10.200.0.2","dropped_pps":15.2}' "id: '100117'" || return 1
  logtest_case '{"producer":"garda-iot","schema_version":2,"timestamp":"2026-12-21T12:00:00.000+07:00","event_type":"telemetry","case_id":null,"final_state":"NORMAL","rtt_ms":21,"packet_rate_pps":1.7}' "id: '100151'" || return 1
  logtest_case '{"producer":"garda-iot","schema_version":2,"timestamp":"2026-12-21T12:00:00.000+07:00","event_type":"state_transition","event_name":"STATE_TRANSITION","case_id":"GARDA-20261221-000001"}' "id: '100125'" || return 1
  # Tanpa timestamp (jalur 100150) dan Suricata asli harus tetap ke 86601.
  logtest_case '{"producer":"garda-iot","schema_version":2,"event_type":"security_event","event_name":"AUTO_BLOCK","case_id":"GARDA-20261221-000001","src_ip":"10.200.0.2"}' "id: '100103'" || return 1
  logtest_case '{"timestamp":"2026-12-21T05:00:00.000000+0000","event_type":"alert","src_ip":"192.0.2.10","alert":{"signature":"test","severity":2}}' "id: '86601'" || return 1
}

if [ "$CHECK_ONLY" -eq 1 ]; then
  T="$(mktemp -d)"
  cp -a "$OSSEC/etc/rules/ids_rules.xml" "$T/" 2>/dev/null || true
  cp -a "$OSSEC/etc/decoders/ids_decoder.xml" "$T/" 2>/dev/null || true
  install -o wazuh -g wazuh -m 660 "$RULES_SRC" "$OSSEC/etc/rules/ids_rules.xml"
  install -o wazuh -g wazuh -m 660 "$DEC_SRC" "$OSSEC/etc/decoders/ids_decoder.xml"
  rc=0; run_logtests || rc=1
  [ -f "$T/ids_rules.xml" ] && cp -a "$T/ids_rules.xml" "$OSSEC/etc/rules/"
  [ -f "$T/ids_decoder.xml" ] && cp -a "$T/ids_decoder.xml" "$OSSEC/etc/decoders/"
  rm -rf "$T"
  [ "$rc" -eq 0 ] && ok "Semua uji logtest lulus (file lama sudah dikembalikan)" || die "Uji logtest gagal"
  exit 0
fi

# ---------- 1. Backup ----------
say "Membuat backup di $BACKUP"
install -d -m 700 "$BACKUP/files"
: > "$BACKUP/existed.txt"; : > "$BACKUP/created.txt"
backup() {
  if [ -e "$1" ]; then
    mkdir -p "$BACKUP/files$(dirname "$1")"; cp -a "$1" "$BACKUP/files$1"; echo "$1" >> "$BACKUP/existed.txt"
  else
    echo "$1" >> "$BACKUP/created.txt"
  fi
}
for p in "$OSSEC/etc/ossec.conf" "$OSSEC/etc/rules/ids_rules.xml" "$OSSEC/etc/decoders/ids_decoder.xml" \
         "$OSSEC/etc/authd.pass" /etc/systemd/system/wazuh-manager.service.d/garda.conf \
         /etc/systemd/system/wazuh-indexer.service.d/garda.conf \
         /etc/systemd/system/garda-manager-health.service /etc/systemd/system/garda-manager-health.timer \
         /usr/local/bin/garda_manager_health_report.py; do
  backup "$p"
done
cat > "$BACKUP/rollback.sh" <<ROLLBACK
#!/usr/bin/env bash
set -u
B="$BACKUP"
while read -r p; do [ -n "\$p" ] && rm -rf "\$p"; done < "\$B/created.txt"
while read -r p; do [ -n "\$p" ] && cp -a "\$B/files\$p" "\$p"; done < "\$B/existed.txt"
systemctl daemon-reload
systemctl restart wazuh-manager
systemctl restart garda-manager-health.timer 2>/dev/null
echo "[ROLLBACK] Wazuh dikembalikan ke kondisi $TS"
ROLLBACK
chmod 700 "$BACKUP/rollback.sh"
ok "Rollback: sudo bash $BACKUP/rollback.sh"

rollback_now() {
  warn "$1"; warn "Rollback otomatis..."
  bash "$BACKUP/rollback.sh" || true
  die "Instalasi dibatalkan, Wazuh dikembalikan."
}

# ---------- 2. Decoder + rules ----------
install -o wazuh -g wazuh -m 660 "$RULES_SRC" "$OSSEC/etc/rules/ids_rules.xml"
install -o wazuh -g wazuh -m 660 "$DEC_SRC" "$OSSEC/etc/decoders/ids_decoder.xml"
run_logtests || rollback_now "Rules baru tidak lulus wazuh-logtest."
ok "Decoder & rules baru lulus uji logtest (legacy srcip, JSON, telemetri)"

# ---------- 3. ossec.conf ----------
CONF="$OSSEC/etc/ossec.conf"
python3 - "$CONF" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
orig = s
# Vulnerability detection: DB feed rusak + VM kecil -> matikan.
s = re.sub(r"(<vulnerability-detection>\s*<enabled>)yes(</enabled>)", r"\1no\2", s, count=1)
# Enrollment wajib password.
s = re.sub(r"(<auth>(?:(?!</auth>).)*?<use_password>)no(</use_password>)", r"\1yes\2", s, count=1, flags=re.S)
if s != orig:
    open(p, "w", encoding="utf-8").write(s)
    print("ossec.conf diperbarui")
else:
    print("ossec.conf tidak perlu diubah")
PY
if grep -q "<use_password>yes</use_password>" "$CONF" && [ ! -s "$OSSEC/etc/authd.pass" ]; then
  python3 -c "import secrets; print(secrets.token_urlsafe(24))" > "$OSSEC/etc/authd.pass"
  chown root:wazuh "$OSSEC/etc/authd.pass"; chmod 640 "$OSSEC/etc/authd.pass"
  ok "Password enrollment dibuat di $OSSEC/etc/authd.pass (agent yang sudah terdaftar tidak terpengaruh)"
fi

# ---------- 4. systemd timeout ----------
for svc in wazuh-manager wazuh-indexer; do
  if systemctl list-unit-files "$svc.service" >/dev/null 2>&1; then
    install -d "/etc/systemd/system/$svc.service.d"
    printf '[Service]\nTimeoutStartSec=300\n' > "/etc/systemd/system/$svc.service.d/garda.conf"
  fi
done
systemctl daemon-reload
ok "Batas waktu start manager/indexer menjadi 5 menit (temuan L12)"

# ---------- 5. Swap ----------
if [ "$(swapon --noheadings | wc -l)" -eq 0 ]; then
  free_gb=$(df --output=avail -BG / | tail -1 | tr -dc '0-9')
  if [ "${free_gb:-0}" -ge 6 ]; then
    fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    echo "/swapfile" >> "$BACKUP/created_swap.txt"
    ok "Swap 2 GB aktif"
  else
    warn "Disk kosong < 6 GB, swap tidak dibuat"
  fi
fi

# ---------- 6. Reporter kesehatan ----------
install -m 750 "$REPO/wazuh/manager/health/garda_manager_health_report.py" /usr/local/bin/garda_manager_health_report.py
install -m 644 "$REPO/wazuh/manager/health/garda-manager-health.service" /etc/systemd/system/
install -m 644 "$REPO/wazuh/manager/health/garda-manager-health.timer" /etc/systemd/system/
systemctl daemon-reload
if [ -s /etc/garda-iot/manager-health.env ]; then
  systemctl enable --now garda-manager-health.timer >/dev/null 2>&1 || true
  systemctl restart garda-manager-health.timer || true
  ok "Reporter kesehatan manager aktif (tiap 10 detik, maks 20 detik per run)"
else
  warn "/etc/garda-iot/manager-health.env belum ada: reporter kesehatan tidak diaktifkan"
fi

# ---------- 7. Restart manager ----------
say "Restart wazuh-manager (bisa 1-3 menit di VM)..."
systemctl restart wazuh-manager || true
for _ in $(seq 1 60); do
  systemctl is-active --quiet wazuh-manager && break
  sleep 5
done
systemctl is-active --quiet wazuh-manager || rollback_now "wazuh-manager tidak mau start."
ok "wazuh-manager aktif"

# ---------- 8. Dashboard ----------
NDJSON="$REPO/wazuh/dashboard/garda_dashboard.ndjson"
DASH_URL="${GARDA_DASH_URL:-https://127.0.0.1}"
DASH_USER="${GARDA_DASH_USER:-admin}"
# Dashboard yang dipakai sekarang adalah v3 (wazuh/dashboard-v3/, dipasang
# lewat deploy_remote.py). Impor v2 di bawah memakai id saved object yang sama
# dan akan MENIMPA v3, jadi hanya dijalankan bila diminta eksplisit.
if [ "${GARDA_IMPORT_V2_DASHBOARD:-0}" != 1 ]; then
  ok "Dashboard dilewati (v3 dikelola terpisah: lihat wazuh/dashboard-v3/README.md)"
  GARDA_DASH_PASS=""
elif [ -z "${GARDA_DASH_PASS:-}" ] && [ -t 0 ]; then
  read -r -s -p "Password '$DASH_USER' Wazuh Dashboard untuk impor dashboard (Enter = lewati): " GARDA_DASH_PASS; echo
fi
if [ -n "${GARDA_DASH_PASS:-}" ]; then
  code=$(curl -sk -o /tmp/garda_import.json -w '%{http_code}' -u "$DASH_USER:$GARDA_DASH_PASS" \
         -H 'osd-xsrf: true' -X POST "$DASH_URL/api/saved_objects/_import?overwrite=true" \
         --form "file=@$NDJSON" || true)
  if [ "$code" = 200 ] && grep -q '"success":true' /tmp/garda_import.json; then
    ok "Dashboard 'GARDA-IoT · SOC near real-time' diimpor"
  else
    warn "Impor dashboard gagal (HTTP $code). Impor manual: Dashboards Management > Saved objects > Import > $NDJSON"
  fi
  rm -f /tmp/garda_import.json
elif [ "${GARDA_IMPORT_V2_DASHBOARD:-0}" = 1 ]; then
  warn "Dashboard tidak diimpor. Impor manual: Dashboards Management > Saved objects > Import > $NDJSON"
fi

cat <<DONE

==================================================================
 FASE 1 TERPASANG di Wazuh Manager
------------------------------------------------------------------
 Dashboard : Wazuh menu > Dashboards > "GARDA-IoT · SOC near real-time"
 Rules     : 100100-100125, 100149-100151 (lihat wazuh/manager/rules/ids_rules.xml)
 ROLLBACK  : sudo bash $BACKUP/rollback.sh
==================================================================
DONE
