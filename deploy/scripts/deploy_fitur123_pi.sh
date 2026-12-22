#!/usr/bin/env bash
# =====================================================================
#  GARDA-IoT · pasang fitur 1-3 (XAI, blokir bertingkat, MITRE) di Pi
# ---------------------------------------------------------------------
#  sudo bash deploy_fitur123_pi.sh <folder staging>
#  Folder staging berisi: edge/{server.py, garda_observability.py,
#  garda_xai.py, garda_offenders.py, dashboard.html, dos_attack.py},
#  alerting/{telegram_webhook.py, ids_alert.py}, scripts/garda-reset-ips
#
#  1. Cek: compile + import modul baru, IDS harus NORMAL & tidak ada uji DoS.
#  2. Backup semua file yang diganti + rollback.sh di
#     /var/backups/garda-fitur123-pi-<waktu>/
#  3. Pasang file (pemilik/izin sama seperti sebelumnya) + tambah baris
#     konfigurasi eksplisit di /etc/garda-iot/garda.env.
#  4. Restart garda-ids lalu telegram-webhook; bila server tidak sehat
#     dalam 90 detik -> ROLLBACK OTOMATIS.
# =====================================================================
set -euo pipefail
trap '' HUP

STAGE="${1:?pakai: sudo bash deploy_fitur123_pi.sh <folder staging>}"
LIVE=/home/zidan/ids_server
OPT=/opt/garda-iot
VENV_PY=$LIVE/venv/bin/python
TS="$(date +%Y%m%d-%H%M%S)"
B=/var/backups/garda-fitur123-pi-$TS
ENVF=/etc/garda-iot/garda.env

say()  { echo -e "\n== $*"; }
ok()   { echo "  [OK] $*"; }
die()  { echo "  [GAGAL] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "jalankan dengan sudo"
for f in edge/server.py edge/garda_observability.py edge/garda_xai.py edge/garda_offenders.py \
         edge/dashboard.html edge/dos_attack.py alerting/telegram_webhook.py alerting/ids_alert.py \
         scripts/garda-reset-ips; do
  [ -f "$STAGE/$f" ] || die "tidak ada $STAGE/$f"
done

# ---------- 1. Cek awal ----------
say "Cek awal"
for f in edge/server.py edge/garda_observability.py edge/garda_xai.py edge/garda_offenders.py \
         edge/dos_attack.py scripts/garda-reset-ips; do
  sudo -u zidan "$VENV_PY" -m py_compile "$STAGE/$f" || die "syntax error $f (venv)"
done
for f in alerting/telegram_webhook.py alerting/ids_alert.py edge/garda_observability.py scripts/garda-reset-ips; do
  /usr/bin/python3 -m py_compile "$STAGE/$f" || die "syntax error $f (python3 sistem)"
done
(cd "$STAGE/edge" && sudo -u zidan "$VENV_PY" -c "import garda_xai, garda_offenders") || die "import modul baru gagal"
ok "compile + import lolos"

STATUS="$(curl -s -m 5 http://127.0.0.1:5000/status || true)"
[ -n "$STATUS" ] || die "server lama tidak menjawab /status; batalkan (cek dulu garda-ids)"
STATE="$(echo "$STATUS" | /usr/bin/python3 -c 'import sys,json; d=json.load(sys.stdin); print("%s|%s|%s" % (d.get("ids_state"), d.get("label"), d.get("ips_last_action")))')"
IFS='|' read -r IDS_STATE LABEL IPS_ACT <<<"$STATE"
if [ "$LABEL" = "dos" ]; then die "label eksperimen sedang 'dos' (uji serangan berjalan); coba lagi nanti"; fi
for i in $(seq 1 30); do
  [ "$IDS_STATE" = "NORMAL" ] && break
  sleep 2
  IDS_STATE="$(curl -s -m 5 http://127.0.0.1:5000/status | /usr/bin/python3 -c 'import sys,json; print(json.load(sys.stdin).get("ids_state"))' || echo '?')"
done
[ "$IDS_STATE" = "NORMAL" ] || die "IDS tidak NORMAL ($IDS_STATE) selama 60 detik; restart ditunda agar insiden tidak terpotong"
ok "IDS NORMAL, label=$LABEL, aksi IPS=$IPS_ACT"

# ---------- 2. Backup + rollback ----------
say "Backup ke $B"
install -d -m 700 "$B/files"
: > "$B/existed.txt"; : > "$B/created.txt"
TARGETS=("$LIVE/server.py" "$LIVE/garda_observability.py" "$LIVE/garda_xai.py" "$LIVE/garda_offenders.py"
         "$LIVE/dashboard.html" "$LIVE/dos_attack.py"
         "$OPT/garda_observability.py" "$OPT/garda_xai.py" "$OPT/garda_offenders.py" "$OPT/dashboard.html"
         /usr/local/bin/telegram_webhook.py /usr/local/bin/garda-reset-ips
         /var/ossec/active-response/bin/ids_alert.py "$ENVF" /var/lib/garda-iot/offenders.json)
for p in "${TARGETS[@]}"; do
  if [ -e "$p" ]; then
    mkdir -p "$B/files$(dirname "$p")"; cp -a "$p" "$B/files$p"; echo "$p" >> "$B/existed.txt"
  else
    echo "$p" >> "$B/created.txt"
  fi
done
cat > "$B/rollback.sh" <<ROLLBACK
#!/usr/bin/env bash
# Kembalikan Pi ke kondisi sebelum fitur 1-3 ($TS).
set -u
B="$B"
while read -r p; do [ -n "\$p" ] && rm -f "\$p"; done < "\$B/created.txt"
while read -r p; do [ -n "\$p" ] && cp -a "\$B/files\$p" "\$p"; done < "\$B/existed.txt"
systemctl restart garda-ids.service
sleep 2
systemctl restart telegram-webhook.service
for i in \$(seq 1 45); do curl -s -m 3 http://127.0.0.1:5000/status >/dev/null && break; sleep 2; done
systemctl is-active garda-ids.service telegram-webhook.service
echo "[ROLLBACK] selesai: file sebelum $TS sudah kembali."
ROLLBACK
chmod 700 "$B/rollback.sh"
ok "backup $(wc -l < "$B/existed.txt") file, rollback: sudo bash $B/rollback.sh"

# ---------- 3. Pasang ----------
say "Pasang file"
install -o zidan -g zidan -m 644 "$STAGE/edge/server.py" "$STAGE/edge/garda_observability.py" \
        "$STAGE/edge/garda_xai.py" "$STAGE/edge/garda_offenders.py" "$STAGE/edge/dashboard.html" "$LIVE/"
install -o zidan -g zidan -m 755 "$STAGE/edge/dos_attack.py" "$LIVE/dos_attack.py"
install -o root -g zidan -m 644 "$STAGE/edge/garda_observability.py" "$STAGE/edge/garda_xai.py" \
        "$STAGE/edge/garda_offenders.py" "$STAGE/edge/dashboard.html" "$OPT/"
install -o root -g root -m 750 "$STAGE/alerting/telegram_webhook.py" /usr/local/bin/telegram_webhook.py
install -o root -g root -m 755 "$STAGE/scripts/garda-reset-ips" /usr/local/bin/garda-reset-ips
if [ -d /var/ossec/active-response/bin ]; then
  install -o root -g wazuh -m 750 "$STAGE/alerting/ids_alert.py" /var/ossec/active-response/bin/ids_alert.py
fi
if ! grep -q '^GARDA_BLOCK_LADDER=' "$ENVF"; then
  cat >> "$ENVF" <<'ENVADD'
# Fitur 1-3 (2026-12-21): tangga blokir pelaku berulang, memori 24 jam, XAI per insiden.
# Ablasi perilaku lama (blokir tetap 60 s): GARDA_BLOCK_LADDER=60
GARDA_CONFIRM_REQUIRE_FLOW=1
GARDA_BLOCK_LADDER=60,600,3600
GARDA_OFFENDER_WINDOW_SECONDS=86400
GARDA_XAI_ENABLED=1
GARDA_XAI_BASELINE_SAMPLES=600
ENVADD
fi
ok "file terpasang"

# ---------- 4. Restart + cek sehat ----------
say "Restart garda-ids"
T0=$(date +%s)
systemctl restart garda-ids.service
HEALTHY=0
for i in $(seq 1 45); do
  if R="$(curl -s -m 3 http://127.0.0.1:5000/status)" && echo "$R" | /usr/bin/python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d.get("ml_ready") is True and d.get("xai_ready") is True and "ips_block" in d
' 2>/dev/null; then HEALTHY=1; break; fi
  sleep 2
done
if [ "$HEALTHY" -ne 1 ]; then
  echo "  [GAGAL] server baru tidak sehat; ROLLBACK OTOMATIS"
  journalctl -u garda-ids -n 30 --no-pager || true
  bash "$B/rollback.sh"
  exit 1
fi
ok "garda-ids sehat dalam $(( $(date +%s) - T0 )) detik (ML + XAI siap)"
systemctl restart telegram-webhook.service
sleep 4
systemctl is-active --quiet telegram-webhook.service && ok "telegram-webhook aktif" || {
  echo "  [GAGAL] telegram-webhook tidak aktif; ROLLBACK OTOMATIS"; journalctl -u telegram-webhook -n 30 --no-pager || true
  bash "$B/rollback.sh"; exit 1; }
echo
echo "SELESAI. Rollback kapan saja: sudo bash $B/rollback.sh"
