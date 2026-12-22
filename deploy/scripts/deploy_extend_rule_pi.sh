#!/usr/bin/env bash
# =====================================================================
#  GARDA-IoT · pasang aturan perpanjangan blokir 2 sampel berturut-turut
# ---------------------------------------------------------------------
#  sudo bash deploy_extend_rule_pi.sh <server.py baru>
#
#  Watchdog hanya memperpanjang blokir bila paket yang dibuang >= 5 pps
#  bertahan 2 sampel berturut-turut (GARDA_BLOCK_EXTEND_SAMPLES=2), supaya
#  lonjakan retransmisi TCP setelah serangan berhenti tidak memperpanjang
#  blokir. GARDA_BLOCK_EXTEND_SAMPLES=1 = perilaku lama (ablation).
#
#  1. Cek: compile, IDS NORMAL, tidak ada uji DoS dan tidak ada blokir aktif.
#  2. Backup server.py + garda.env + rollback.sh di
#     /var/backups/garda-extend-rule-pi-<waktu>/
#  3. Pasang server.py (zidan:zidan 644) + baris konfigurasi di garda.env.
#  4. Restart garda-ids saja; bila tidak sehat dalam 90 detik -> ROLLBACK.
# =====================================================================
set -euo pipefail
trap '' HUP

NEW="${1:?pakai: sudo bash deploy_extend_rule_pi.sh <server.py baru>}"
LIVE=/home/zidan/ids_server
VENV_PY=$LIVE/venv/bin/python
TS="$(date +%Y%m%d-%H%M%S)"
B=/var/backups/garda-extend-rule-pi-$TS
ENVF=/etc/garda-iot/garda.env

say()  { echo -e "\n== $*"; }
ok()   { echo "  [OK] $*"; }
die()  { echo "  [GAGAL] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "jalankan dengan sudo"
[ -f "$NEW" ] || die "tidak ada $NEW"

say "Cek awal"
sudo -u zidan "$VENV_PY" -m py_compile "$NEW" || die "syntax error (venv)"
grep -q 'GARDA_BLOCK_EXTEND_SAMPLES' "$NEW" || die "server.py baru tidak memuat aturan GARDA_BLOCK_EXTEND_SAMPLES"
ok "compile lolos"
read_state() {
  # ids_state + aksi IPS dari /status; label eksperimen dari sampel telemetri terakhir.
  local st lb
  st="$(curl -s -m 5 http://127.0.0.1:5000/status | /usr/bin/python3 -c '
import sys, json
d = json.load(sys.stdin)
print("%s|%s" % (d.get("ids_state"), d.get("ips_last_action")))' 2>/dev/null || echo '?|?')"
  lb="$(tail -n 1 /var/log/garda-iot/telemetry.jsonl | /usr/bin/python3 -c '
import sys, json
print(json.loads(sys.stdin.read()).get("label", "?"))' 2>/dev/null || echo '?')"
  echo "${st%%|*}|$lb|${st#*|}"
}
READY=0
for i in $(seq 1 30); do
  IFS='|' read -r IDS_STATE LABEL IPS_ACT <<<"$(read_state || echo '?|?|?')"
  BLOCKED=0
  nft list set inet ids_ips_auto blocked_attackers 2>/dev/null | grep -q 'elements' && BLOCKED=1
  if [ "$IDS_STATE" = "NORMAL" ] && [ "$LABEL" != "dos" ] && [ "$BLOCKED" -eq 0 ]; then READY=1; break; fi
  sleep 2
done
[ "$READY" -eq 1 ] || die "belum aman untuk restart (ids=$IDS_STATE label=$LABEL blokir_aktif=$BLOCKED); coba lagi nanti"
ok "IDS NORMAL, label=$LABEL, aksi IPS terakhir=$IPS_ACT, tidak ada blokir aktif"

say "Backup ke $B"
install -d -m 700 "$B/files$LIVE" "$B/files/etc/garda-iot"
cp -a "$LIVE/server.py" "$B/files$LIVE/server.py"
cp -a "$ENVF" "$B/files$ENVF"
cat > "$B/rollback.sh" <<ROLLBACK
#!/usr/bin/env bash
# Kembalikan server.py + garda.env ke kondisi sebelum aturan 2 sampel ($TS).
set -u
cp -a "$B/files$LIVE/server.py" "$LIVE/server.py"
cp -a "$B/files$ENVF" "$ENVF"
systemctl restart garda-ids.service
for i in \$(seq 1 45); do curl -s -m 3 http://127.0.0.1:5000/status >/dev/null && break; sleep 2; done
systemctl is-active garda-ids.service
echo "[ROLLBACK] selesai: server.py dan garda.env sebelum $TS sudah kembali."
ROLLBACK
chmod 700 "$B/rollback.sh"
ok "rollback: sudo bash $B/rollback.sh"

say "Pasang"
install -o zidan -g zidan -m 644 "$NEW" "$LIVE/server.py"
if ! grep -q '^GARDA_BLOCK_EXTEND_SAMPLES=' "$ENVF"; then
  cat >> "$ENVF" <<'ENVADD'
# 2026-12-22: blokir hanya diperpanjang bila paket dibuang >= GARDA_FLOW_MIN_PPS
# bertahan N sampel watchdog berturut-turut (lonjakan retransmisi TCP diabaikan).
# Ablasi perilaku lama: GARDA_BLOCK_EXTEND_SAMPLES=1
GARDA_BLOCK_EXTEND_SAMPLES=2
ENVADD
fi
ok "server.py + garda.env terpasang"

say "Restart garda-ids"
T0=$(date +%s)
systemctl restart garda-ids.service
HEALTHY=0
for i in $(seq 1 45); do
  if R="$(curl -s -m 3 http://127.0.0.1:5000/status)" && echo "$R" | /usr/bin/python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d.get("ml_ready") is True and d.get("xai_ready") is True and "ips_block" in d
assert d["ips_extend_rule"]["consecutive_samples"] == 2
' 2>/dev/null; then HEALTHY=1; break; fi
  sleep 2
done
if [ "$HEALTHY" -ne 1 ]; then
  echo "  [GAGAL] server baru tidak sehat; ROLLBACK OTOMATIS"
  journalctl -u garda-ids -n 30 --no-pager || true
  bash "$B/rollback.sh"
  exit 1
fi
ok "garda-ids sehat dalam $(( $(date +%s) - T0 )) detik (ML + XAI siap, aturan 2 sampel aktif)"
echo
echo "SELESAI. Rollback kapan saja: sudo bash $B/rollback.sh"
