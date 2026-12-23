#!/usr/bin/env bash
# =====================================================================
#  GARDA-IoT · Fase 1 · installer Raspberry Pi (aman, dengan backup)
# ---------------------------------------------------------------------
#  Jalankan dari folder repo di Raspberry Pi:
#     sudo bash deploy/install_pi.sh            # pasang
#     sudo bash deploy/install_pi.sh --check    # hanya periksa, tidak mengubah apa pun
#
#  Yang dilakukan:
#   1. Backup semua file yang akan diganti ke /var/backups/garda-fase1-<waktu>/
#      dan membuat rollback.sh di folder itu.
#   2. Memasang server.py, observability, dashboard, dos_attack.py,
#      Telegram controller v2, Active Response cadangan, nftables baru,
#      modul XAI (garda_xai.py), tangga blokir pelaku berulang
#      (garda_offenders.py) dan perintah operator garda-reset-ips.
#   3. Membuat konfigurasi /etc/garda-iot/garda.env (nilai sama dengan
#      testbed sekarang) dan token operator terpisah.
#   4. Menjalankan server sebagai service (garda-ids) + jaringan uji saat
#      boot (garda-net). Tampilan terminal: garda-monitor
#   5. Mematikan ngrok, mengamankan izin file log, memindahkan skrip lama
#      ids_alert.sh (berisi token bot) ke folder backup.
#   6. Memeriksa hasil. Jika server tidak sehat, ROLLBACK OTOMATIS.
#
#  Rollback manual kapan saja:
#     sudo bash /var/backups/garda-fase1-<waktu>/rollback.sh
# =====================================================================
set -euo pipefail
# Tetap lanjut walau koneksi SSH putus di tengah instalasi.
trap '' HUP

REPO="$(cd "$(dirname "$0")/.." && pwd)"
GARDA_USER="${GARDA_USER:-${SUDO_USER:-zidan}}"
LIVE_DIR="${GARDA_LIVE_DIR:-/home/$GARDA_USER/ids_server}"
TS="$(date +%Y%m%d-%H%M%S)"
BACKUP="/var/backups/garda-fase1-$TS"
CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

say()  { printf '\033[96m[GARDA]\033[0m %s\n' "$*"; }
ok()   { printf '\033[92m[ OK ]\033[0m %s\n' "$*"; }
warn() { printf '\033[93m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[91m[GAGAL]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Jalankan dengan sudo: sudo bash deploy/install_pi.sh"
id "$GARDA_USER" >/dev/null 2>&1 || die "User $GARDA_USER tidak ada (atur GARDA_USER=...)"
[ -d "$LIVE_DIR" ] || die "Folder server $LIVE_DIR tidak ada (atur GARDA_LIVE_DIR=...)"
command -v nft >/dev/null || die "nft tidak ditemukan"

# ---------- 0. Pemeriksaan awal ----------
say "Repo        : $REPO"
say "User        : $GARDA_USER"
say "Folder live : $LIVE_DIR"

PY=""
for cand in "$LIVE_DIR/venv/bin/python" "$LIVE_DIR/.venv/bin/python" \
            "/home/$GARDA_USER/venv/bin/python" "/home/$GARDA_USER/.venv/bin/python" \
            "/home/$GARDA_USER/ids_venv/bin/python" /usr/bin/python3; do
  if [ -x "$cand" ] && sudo -u "$GARDA_USER" "$cand" -c \
      "import flask, waitress, pandas, joblib, sklearn, xgboost, psutil" >/dev/null 2>&1; then
    PY="$cand"; break
  fi
done
[ -n "$PY" ] || die "Tidak menemukan Python yang punya flask/waitress/sklearn/xgboost. Atur venv dulu."
ok "Python server: $PY"

for f in edge-server/server.py edge-server/garda_observability.py edge-server/dos_attack.py \
         edge-server/garda_attack_common.py edge-server/syn_flood.py edge-server/slowloris.py \
         edge-server/garda_xai.py edge-server/garda_offenders.py edge-server/garda_gateway.py \
         edge-server/garda_seqguard.py edge-server/garda_benign_client.py deploy/scripts/garda-reset-ips \
         deploy/scripts/garda-repeat-runs alerting/telegram_webhook.py alerting/ids_alert.py; do
  "$PY" -m py_compile "$REPO/$f" || die "Syntax error di $f"
done
ok "Semua file Python lolos pemeriksaan syntax"

for m in model_rf.pkl model_xgb.pkl label_encoder.pkl; do
  [ -f "$LIVE_DIR/$m" ] || [ -f "$LIVE_DIR/models/$m" ] || die "Model $m tidak ada di $LIVE_DIR"
done
ok "Model ML ditemukan"

if [ "$CHECK_ONLY" -eq 1 ]; then
  ok "Mode --check selesai. Tidak ada yang diubah."
  exit 0
fi

# ---------- 1. Backup ----------
say "Membuat backup di $BACKUP"
install -d -m 700 "$BACKUP/files"
backup() {  # backup <path>  (file atau folder; dicatat walau tidak ada)
  local p="$1"
  if [ -e "$p" ]; then
    mkdir -p "$BACKUP/files$(dirname "$p")"
    cp -a "$p" "$BACKUP/files$p"
    echo "$p" >> "$BACKUP/existed.txt"
  else
    echo "$p" >> "$BACKUP/created.txt"
  fi
}
for p in "$LIVE_DIR/server.py" "$LIVE_DIR/garda_observability.py" "$LIVE_DIR/dos_attack.py" \
         "$LIVE_DIR/garda_attack_common.py" "$LIVE_DIR/syn_flood.py" "$LIVE_DIR/slowloris.py" \
         "$LIVE_DIR/garda_xai.py" "$LIVE_DIR/garda_offenders.py" "$LIVE_DIR/garda_gateway.py" \
         "$LIVE_DIR/garda_seqguard.py" /usr/local/bin/garda-reset-ips \
         /usr/local/bin/garda-repeat-runs \
         "$LIVE_DIR/dashboard.html" /opt/garda-iot /usr/local/bin/telegram_webhook.py \
         /var/ossec/active-response/bin/ids_alert.py /etc/systemd/system/telegram-webhook.service \
         /etc/systemd/system/garda-ids.service /etc/systemd/system/garda-net.service \
         /etc/systemd/system/garda-reports.service \
         /etc/garda-iot /etc/ids-telegram.env /usr/local/bin/garda-monitor /etc/sudoers.d/garda-nft; do
  backup "$p"
done
touch "$BACKUP/existed.txt" "$BACKUP/created.txt"
nft list ruleset > "$BACKUP/nft_ruleset.txt" 2>/dev/null || true
systemctl is-active telegram-webhook.service > "$BACKUP/telegram_was_active.txt" 2>/dev/null || true
MANUAL_PID="$(pgrep -u "$GARDA_USER" -f "python.* server.py" | head -1 || true)"
if [ -n "$MANUAL_PID" ]; then
  tr '\0' ' ' < "/proc/$MANUAL_PID/cmdline" > "$BACKUP/manual_server_cmd.txt" || true
  readlink "/proc/$MANUAL_PID/cwd" > "$BACKUP/manual_server_cwd.txt" || true
fi

cat > "$BACKUP/rollback.sh" <<ROLLBACK
#!/usr/bin/env bash
# Kembalikan Raspberry Pi ke kondisi sebelum Fase 1 ($TS).
set -u
B="$BACKUP"
echo "[ROLLBACK] menghentikan service baru..."
systemctl disable --now garda-ids.service 2>/dev/null
systemctl disable --now garda-reports.service 2>/dev/null
systemctl disable garda-net.service 2>/dev/null
systemctl stop telegram-webhook.service 2>/dev/null
while read -r p; do [ -n "\$p" ] && rm -rf "\$p"; done < "\$B/created.txt"
while read -r p; do
  [ -n "\$p" ] || continue
  rm -rf "\$p"; mkdir -p "\$(dirname "\$p")"; cp -a "\$B/files\$p" "\$p"
done < "\$B/existed.txt"
[ -f "\$B/files/usr/local/bin/ids_alert.sh" ] && cp -a "\$B/files/usr/local/bin/ids_alert.sh" /usr/local/bin/ids_alert.sh
if [ -s "\$B/nft_ruleset.txt" ]; then
  nft list table inet ids_ips_auto >/dev/null 2>&1 && nft delete table inet ids_ips_auto
  grep -q "table inet ids_ips_auto" "\$B/nft_ruleset.txt" && \
    awk '/^table inet ids_ips_auto/,/^}/' "\$B/nft_ruleset.txt" | nft -f - 2>/dev/null
fi
systemctl daemon-reload
grep -q active "\$B/telegram_was_active.txt" 2>/dev/null && systemctl restart telegram-webhook.service
echo "[ROLLBACK] selesai. File lama sudah kembali."
if [ -f "\$B/manual_server_cmd.txt" ]; then
  echo "Jalankan server seperti sebelumnya:"
  echo "  cd \$(cat "\$B/manual_server_cwd.txt") && \$(cat "\$B/manual_server_cmd.txt")"
fi
ROLLBACK
chmod 700 "$BACKUP/rollback.sh"
ok "Backup selesai. Rollback: sudo bash $BACKUP/rollback.sh"

rollback_now() {
  warn "$1"
  warn "Menjalankan rollback otomatis..."
  bash "$BACKUP/rollback.sh" || true
  die "Instalasi dibatalkan, sistem dikembalikan. Kirim output ini untuk dianalisis."
}

# ---------- 2. Konfigurasi ----------
say "Menyiapkan /etc/garda-iot"
install -d -m 755 /etc/garda-iot
ENVF=/etc/garda-iot/garda.env
touch "$ENVF"
add_env() {  # add_env KEY VALUE  (hanya jika KEY belum ada)
  grep -q "^$1=" "$ENVF" || echo "$1=$2" >> "$ENVF"
}
add_env GARDA_ESP32_IP 192.168.1.76
add_env GARDA_PI_IP 192.168.1.19
add_env GARDA_WAZUH_IP 192.168.1.78
add_env GARDA_ATTACKER_IP 10.200.0.2
add_env GARDA_IDS_HOST_IP 10.200.0.1
add_env GARDA_LAN_IF wlan0
add_env GARDA_HOST_VETH veth-ids-host
add_env GARDA_IDS_TOKEN_PATH "$LIVE_DIR/.ids_test_token"
add_env GARDA_OPERATOR_TOKEN_FILE /etc/garda-iot/operator.token
add_env GARDA_CONFIRM_K 10
add_env GARDA_RECOVERY_R 5
add_env GARDA_CONFIRM_MODE consecutive
add_env GARDA_IPS_THRESHOLD 20
add_env GARDA_BLOCK_SECONDS 60
add_env GARDA_REPEAT_MEMORY_SECONDS 300
chmod 644 "$ENVF"

if [ ! -s /etc/garda-iot/operator.token ]; then
  python3 -c "import secrets; print(secrets.token_hex(32))" > /etc/garda-iot/operator.token
fi
chown root:"$GARDA_USER" /etc/garda-iot/operator.token
chmod 640 /etc/garda-iot/operator.token
[ -s "$LIVE_DIR/.ids_test_token" ] || die "Token uji $LIVE_DIR/.ids_test_token tidak ada"
ok "Token operator terpisah dari token skrip serangan"

if [ -f /etc/ids-telegram.env ]; then
  for kv in "GARDA_OPERATOR_TOKEN_FILE=/etc/garda-iot/operator.token" \
            "GARDA_IDS_TOKEN_PATH=$LIVE_DIR/.ids_test_token" \
            "GARDA_ATTACKER_IP=10.200.0.2"; do
    grep -q "^${kv%%=*}=" /etc/ids-telegram.env || echo "$kv" >> /etc/ids-telegram.env
  done
  chown root:root /etc/ids-telegram.env; chmod 600 /etc/ids-telegram.env
else
  warn "/etc/ids-telegram.env tidak ada: Telegram tidak akan aktif"
fi

# ---------- 3. File program ----------
say "Memasang file program"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 644 "$REPO/edge-server/server.py" "$LIVE_DIR/server.py"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 644 "$REPO/edge-server/garda_observability.py" "$LIVE_DIR/garda_observability.py"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 644 "$REPO/edge-server/garda_xai.py" "$LIVE_DIR/garda_xai.py"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 644 "$REPO/edge-server/garda_offenders.py" "$LIVE_DIR/garda_offenders.py"
# Dataset v2: modul wajib server.py (counter gerbang + anti-replay)
install -o "$GARDA_USER" -g "$GARDA_USER" -m 644 "$REPO/edge-server/garda_gateway.py" "$REPO/edge-server/garda_seqguard.py" "$LIVE_DIR/"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 644 "$REPO/edge-server/dashboard.html" "$LIVE_DIR/dashboard.html"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 755 "$REPO/edge-server/dos_attack.py" "$LIVE_DIR/dos_attack.py"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 644 "$REPO/edge-server/garda_attack_common.py" "$LIVE_DIR/garda_attack_common.py"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 755 "$REPO/edge-server/syn_flood.py" "$LIVE_DIR/syn_flood.py"
install -o "$GARDA_USER" -g "$GARDA_USER" -m 755 "$REPO/edge-server/slowloris.py" "$LIVE_DIR/slowloris.py"
install -d -m 755 /opt/garda-iot /opt/garda-iot/deploy/scripts /opt/garda-iot/deploy/nftables
install -m 644 "$REPO/edge-server/garda_observability.py" /opt/garda-iot/garda_observability.py
install -m 644 "$REPO/edge-server/garda_xai.py" "$REPO/edge-server/garda_offenders.py" "$REPO/edge-server/garda_gateway.py" \
        "$REPO/edge-server/garda_seqguard.py" "$REPO/edge-server/garda_benign_client.py" /opt/garda-iot/
install -m 644 "$REPO/edge-server/dashboard.html" /opt/garda-iot/dashboard.html
install -m 644 "$REPO/edge-server/garda_reports.py" "$REPO/edge-server/garda_reports.html" /opt/garda-iot/
install -m 755 "$REPO/deploy/scripts/setup_namespace.sh" "$REPO/deploy/scripts/setup_nftables.sh" \
        "$REPO/deploy/scripts/setup_gateway.sh" "$REPO/deploy/scripts/setup_benign_ns.sh" /opt/garda-iot/deploy/scripts/
install -m 644 "$REPO/deploy/nftables/ids_ips_auto.nft.template" "$REPO/deploy/nftables/garda_gw.nft.template" /opt/garda-iot/deploy/nftables/
install -m 750 "$REPO/alerting/telegram_webhook.py" /usr/local/bin/telegram_webhook.py
if [ -d /var/ossec/active-response/bin ]; then
  install -o root -g wazuh -m 750 "$REPO/alerting/ids_alert.py" /var/ossec/active-response/bin/ids_alert.py
fi
install -m 755 "$REPO/deploy/scripts/garda-monitor" /usr/local/bin/garda-monitor
install -m 755 "$REPO/deploy/scripts/garda-reset-ips" /usr/local/bin/garda-reset-ips
install -m 755 "$REPO/deploy/scripts/garda-repeat-runs" /usr/local/bin/garda-repeat-runs

# Folder log/state: milik user server, root (controller) tetap bisa menulis.
install -d -o "$GARDA_USER" -g "$GARDA_USER" -m 2775 /var/log/garda-iot /var/log/garda-iot/cases /var/lib/garda-iot
install -d -o root -g root -m 750 /var/lib/garda-iot/telegram /var/lib/garda-iot/telegram/outbox
find /var/log/garda-iot -type f -exec chown "$GARDA_USER:$GARDA_USER" {} + -exec chmod 664 {} +
find /var/lib/garda-iot -maxdepth 1 -type f ! -name '*.token' -exec chown "$GARDA_USER:$GARDA_USER" {} +
touch /var/log/ids_alerts.log; chown "$GARDA_USER:$GARDA_USER" /var/log/ids_alerts.log; chmod 640 /var/log/ids_alerts.log
ok "File terpasang; ids_alerts.log sekarang 640 (temuan L8)"

# sudo nft tanpa password untuk server (IPS)
# !pam_session: server memanggil nft berkali-kali per menit; tanpa ini setiap
# panggilan menjadi alert Wazuh "session opened/closed" (5501/5502). Jejak
# audit sudo (5402) tetap ada.
{
  echo "$GARDA_USER ALL=(root) NOPASSWD: /usr/sbin/nft"
  echo "Defaults!/usr/sbin/nft !pam_session"
} > /tmp/garda-nft.$$
if visudo -cf /tmp/garda-nft.$$ >/dev/null; then
  install -m 440 /tmp/garda-nft.$$ /etc/sudoers.d/garda-nft
fi
rm -f /tmp/garda-nft.$$

# ---------- 4. Bersih-bersih keamanan ----------
if [ -f /usr/local/bin/ids_alert.sh ]; then
  mv /usr/local/bin/ids_alert.sh "$BACKUP/files/usr/local/bin/ids_alert.sh" 2>/dev/null || \
    { mkdir -p "$BACKUP/files/usr/local/bin"; mv /usr/local/bin/ids_alert.sh "$BACKUP/files/usr/local/bin/"; }
  chmod 600 "$BACKUP/files/usr/local/bin/ids_alert.sh"
  ok "Skrip lama ids_alert.sh (berisi token bot) dipindah ke backup (temuan L7)"
fi
# ngrok TIDAK dimatikan otomatis: bisa jadi itu jalur SSH Anda dari luar rumah.
# Dashboard sudah menolak akses lewat tunnel. Untuk mematikannya (saat di LAN):
#   sudo GARDA_STOP_NGROK=1 bash deploy/install_pi.sh
if pgrep -x ngrok >/dev/null; then
  if [ "${GARDA_STOP_NGROK:-0}" = 1 ]; then
    pkill -x ngrok || true
    ok "ngrok dihentikan (temuan L5)"
  else
    warn "ngrok masih berjalan (dibiarkan agar akses SSH jarak jauh tidak putus)"
  fi
fi

# ---------- 5. Service ----------
say "Memasang service systemd"
install -m 644 "$REPO/deploy/systemd/garda-net.service" /etc/systemd/system/garda-net.service
sed -e "s|__USER__|$GARDA_USER|g" -e "s|__LIVE_DIR__|$LIVE_DIR|g" -e "s|__PYTHON__|$PY|g" \
    "$REPO/deploy/systemd/garda-ids.service" > /etc/systemd/system/garda-ids.service
install -m 644 "$REPO/deploy/systemd/telegram-webhook.service" /etc/systemd/system/telegram-webhook.service
sed -e "s|__USER__|$GARDA_USER|g" -e "s|__LIVE_DIR__|$LIVE_DIR|g" -e "s|__PYTHON__|$PY|g" \
    "$REPO/deploy/systemd/garda-reports.service" > /etc/systemd/system/garda-reports.service
systemctl daemon-reload

if [ -n "$MANUAL_PID" ]; then
  say "Menghentikan server manual (PID $MANUAL_PID); mulai sekarang berjalan sebagai service"
  kill "$MANUAL_PID" 2>/dev/null || true
  sleep 3
  kill -9 "$MANUAL_PID" 2>/dev/null || true
fi

systemctl enable garda-net.service >/dev/null 2>&1
systemctl restart garda-net.service || rollback_now "garda-net gagal (namespace/nftables)."
systemctl enable garda-ids.service >/dev/null 2>&1
systemctl restart garda-ids.service
if [ -f /etc/ids-telegram.env ]; then
  systemctl enable telegram-webhook.service >/dev/null 2>&1
  systemctl restart telegram-webhook.service
fi
# Laporan & Log (port 5080): terpisah, hanya membaca log. Gagal = peringatan saja.
if "$PY" -c "import waitress" 2>/dev/null; then
  systemctl enable garda-reports.service >/dev/null 2>&1
  systemctl restart garda-reports.service || warn "garda-reports gagal start (journalctl -u garda-reports)"
else
  warn "waitress belum terpasang di venv; layanan Laporan & Log dilewati"
fi

# ---------- 6. Verifikasi ----------
say "Memeriksa hasil (maks 60 detik)..."
healthy=0
for _ in $(seq 1 30); do
  if curl -fsS -m 2 http://127.0.0.1:5000/health >/dev/null 2>&1; then healthy=1; break; fi
  sleep 2
done
[ "$healthy" -eq 1 ] || rollback_now "Server tidak menjawab /health. Log: journalctl -u garda-ids -n 50"
ok "Server GARDA berjalan (service garda-ids)"

nft list chain inet ids_ips_auto forward 2>/dev/null | grep -q garda_drop \
  && ok "nftables IPS aktif dengan counter atribusi" || warn "Table nftables belum lengkap"
ip netns list | grep -qw ids-attacker && ok "Namespace penguji ids-attacker siap" || warn "Namespace belum ada"

if [ -f /etc/ids-telegram.env ]; then
  sleep 6
  if [ -f /var/lib/garda-iot/telegram_heartbeat.json ]; then
    ok "Telegram controller hidup (heartbeat ada)"
  else
    warn "Heartbeat Telegram belum muncul. Cek: journalctl -u telegram-webhook -n 30"
  fi
fi

cat <<DONE

==================================================================
 FASE 1 TERPASANG di Raspberry Pi
------------------------------------------------------------------
 Tampilan terminal live : garda-monitor
 Dashboard web          : http://192.168.1.19:5000/garda/dashboard
 Laporan & Log (unduh)  : http://<IP Tailscale Pi>:5080/  (hanya lewat Tailscale)
 Uji serangan           : cd $LIVE_DIR && sudo ip netns exec ids-attacker $PY dos_attack.py
 Uji putus-sambung      : ... dos_attack.py --pulse 15:10 --duration 120
 Reset riwayat pelaku   : garda-reset-ips   (antar-run eksperimen; cek: garda-reset-ips --status)
 Ulangi run bersih      : sudo garda-repeat-runs   (10 run; --sah 10 --runs 15; nilai run lama: --audit)
 Status service         : systemctl status garda-ids telegram-webhook garda-net
 ROLLBACK               : sudo bash $BACKUP/rollback.sh
==================================================================
DONE
