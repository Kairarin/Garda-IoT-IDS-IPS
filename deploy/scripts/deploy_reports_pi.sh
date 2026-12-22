#!/usr/bin/env bash
# =====================================================================
#  GARDA-IoT · pasang layanan "Laporan & Log" (unduhan SOC) di Raspberry Pi
# ---------------------------------------------------------------------
#  sudo bash deploy/scripts/deploy_reports_pi.sh [folder repo]
#
#  Layanan baru garda-reports (port 5080) hanya MEMBACA log
#  /var/log/garda-iot/*.jsonl dan dataset CSV, lalu membuat paket ZIP
#  (CSV / JSONL / laporan HTML, bisa dipecah per jam/shift/hari/minggu).
#
#  Aman untuk rekaman yang sedang berjalan:
#    - garda-ids TIDAK direstart dan file server.py tidak disentuh.
#    - Tombol "Laporan & Log" di dashboard Pi hanya dipasang bila
#      dashboard.html live sama persis dengan versi repo sebelumnya
#      (dashboard dibaca ulang tiap permintaan, jadi tanpa restart).
#    - Layanan berjalan dengan prioritas CPU/disk rendah.
#
#  1. Cek: root, file ada, compile + import flask/waitress di venv,
#     port 5080 kosong.
#  2. Backup + rollback.sh di /var/backups/garda-reports-pi-<waktu>/
#  3. Pasang file, service systemd, nyalakan.
#  4. Cek /healthz (maks 40 detik) dan garda-ids tetap aktif;
#     gagal -> ROLLBACK otomatis.
# =====================================================================
set -euo pipefail
trap '' HUP

REPO="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
GARDA_USER="${GARDA_USER:-zidan}"
LIVE="${GARDA_LIVE_DIR:-/home/$GARDA_USER/ids_server}"
PY="${GARDA_PYTHON:-$LIVE/venv/bin/python}"
PORT=5080
TS="$(date +%Y%m%d-%H%M%S)"
B=/var/backups/garda-reports-pi-$TS
UNIT=/etc/systemd/system/garda-reports.service
# sha256 dashboard.html di repo SEBELUM tombol Laporan ditambahkan (commit f0acc83).
DASH_BASE_SHA=31b0761deec49781286f6e61b82091f758196d9dd34f02bb3b81e4f3b9f08c67

say()  { echo -e "\n== $*"; }
ok()   { echo "  [OK] $*"; }
warn() { echo "  [!]  $*"; }
die()  { echo "  [GAGAL] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "jalankan dengan sudo"
for f in edge-server/garda_reports.py edge-server/garda_reports.html deploy/systemd/garda-reports.service; do
  [ -f "$REPO/$f" ] || die "tidak ada $REPO/$f"
done
[ -x "$PY" ] || die "python venv tidak ada: $PY (atur GARDA_PYTHON=...)"
[ -d "$LIVE" ] || die "folder server tidak ada: $LIVE"

say "Cek awal"
sudo -u "$GARDA_USER" "$PY" -m py_compile "$REPO/edge-server/garda_reports.py" || die "syntax error"
sudo -u "$GARDA_USER" "$PY" -c "import flask, waitress" 2>/dev/null \
  || die "venv belum punya flask + waitress (pip install waitress di $LIVE/venv)"
ok "compile + import lolos"
if ss -ltn "sport = :$PORT" 2>/dev/null | grep -q LISTEN && ! systemctl is-active -q garda-reports.service; then
  die "port $PORT sudah dipakai program lain"
fi
IDS_WAS_ACTIVE="$(systemctl is-active garda-ids.service 2>/dev/null || true)"
ok "garda-ids: $IDS_WAS_ACTIVE (tidak akan direstart)"

say "Backup ke $B"
install -d -m 700 "$B/files"
: > "$B/existed.txt"; : > "$B/created.txt"
for p in /opt/garda-iot/garda_reports.py /opt/garda-iot/garda_reports.html "$UNIT" \
         "$LIVE/dashboard.html" /opt/garda-iot/dashboard.html; do
  if [ -e "$p" ]; then
    mkdir -p "$B/files$(dirname "$p")"; cp -a "$p" "$B/files$p"; echo "$p" >> "$B/existed.txt"
  else
    echo "$p" >> "$B/created.txt"
  fi
done
systemctl is-enabled garda-reports.service > "$B/was_enabled.txt" 2>/dev/null || true
cat > "$B/rollback.sh" <<ROLLBACK
#!/usr/bin/env bash
# Kembalikan kondisi sebelum layanan Laporan & Log ($TS). garda-ids tidak disentuh.
set -u
B="$B"
systemctl disable --now garda-reports.service 2>/dev/null
while read -r p; do [ -n "\$p" ] && rm -f "\$p"; done < "\$B/created.txt"
while read -r p; do [ -n "\$p" ] && cp -a "\$B/files\$p" "\$p"; done < "\$B/existed.txt"
systemctl daemon-reload
if grep -q enabled "\$B/was_enabled.txt" 2>/dev/null; then systemctl enable --now garda-reports.service; fi
echo "[ROLLBACK] selesai: layanan laporan kembali ke kondisi sebelum $TS."
ROLLBACK
chmod 700 "$B/rollback.sh"
ok "rollback: sudo bash $B/rollback.sh"

rollback_now() { warn "$1"; warn "menjalankan rollback..."; bash "$B/rollback.sh"; exit 1; }

say "Pasang file"
install -d -m 755 /opt/garda-iot
install -m 644 "$REPO/edge-server/garda_reports.py" "$REPO/edge-server/garda_reports.html" /opt/garda-iot/
sed -e "s|__USER__|$GARDA_USER|g" -e "s|__LIVE_DIR__|$LIVE|g" -e "s|__PYTHON__|$PY|g" \
    "$REPO/deploy/systemd/garda-reports.service" > "$UNIT"
chmod 644 "$UNIT"
ok "/opt/garda-iot/garda_reports.{py,html} + $UNIT"

if [ -f "$REPO/edge-server/dashboard.html" ] && grep -q reportsLink "$REPO/edge-server/dashboard.html"; then
  LIVE_SHA="$(sha256sum "$LIVE/dashboard.html" 2>/dev/null | cut -d' ' -f1 || true)"
  NEW_SHA="$(sha256sum "$REPO/edge-server/dashboard.html" | cut -d' ' -f1)"
  if [ "$LIVE_SHA" = "$NEW_SHA" ]; then
    ok "dashboard Pi sudah punya tombol Laporan"
  elif [ "$LIVE_SHA" = "$DASH_BASE_SHA" ]; then
    install -o "$GARDA_USER" -g "$GARDA_USER" -m 644 "$REPO/edge-server/dashboard.html" "$LIVE/dashboard.html"
    install -m 644 "$REPO/edge-server/dashboard.html" /opt/garda-iot/dashboard.html
    ok "tombol 'Laporan & Log' ditambahkan ke dashboard Pi (tanpa restart)"
  else
    warn "dashboard.html live berbeda dari repo; tombol TIDAK dipasang agar tidak menimpa perubahan."
    warn "Buka halaman laporan langsung: http://<IP Pi>:$PORT/"
  fi
fi

say "Nyalakan layanan"
systemctl daemon-reload
systemctl enable garda-reports.service >/dev/null 2>&1
systemctl restart garda-reports.service
healthy=0
for _ in $(seq 1 20); do
  if curl -fsS -m 2 "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then healthy=1; break; fi
  sleep 2
done
[ "$healthy" -eq 1 ] || rollback_now "layanan tidak menjawab /healthz. Log: journalctl -u garda-reports -n 40"
ok "garda-reports berjalan"
IDS_NOW="$(systemctl is-active garda-ids.service 2>/dev/null || true)"
[ "$IDS_NOW" = "$IDS_WAS_ACTIVE" ] && ok "garda-ids tetap $IDS_NOW" || warn "status garda-ids berubah: $IDS_WAS_ACTIVE -> $IDS_NOW"

TS_IP="$(ip -4 -o addr show tailscale0 2>/dev/null | awk '{sub(/\/.*/,"",$4);print $4;exit}')"
cat <<DONE

==================================================================
 LAPORAN & LOG TERPASANG
------------------------------------------------------------------
 Alamat     : http://${TS_IP:-<IP Tailscale Pi>}:$PORT/   (hanya lewat Tailscale)
 LAN/WiFi   : ditolak (tanpa login). Buka akses LAN hanya bila perlu:
              GARDA_REPORTS_ALLOWED_NETS=100.64.0.0/10,192.168.1.0/24 di garda.env
 Dashboard  : tombol "Laporan & Log" di /garda/dashboard
 Status     : systemctl status garda-reports
 ROLLBACK   : sudo bash $B/rollback.sh
==================================================================
DONE
