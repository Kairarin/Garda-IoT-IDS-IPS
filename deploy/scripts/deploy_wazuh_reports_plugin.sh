#!/usr/bin/env bash
# =====================================================================
#  GARDA-IoT · pasang halaman "Laporan & Log" DI DALAM Wazuh Dashboard
# ---------------------------------------------------------------------
#  Jalankan di VM Wazuh:
#    sudo bash deploy/scripts/deploy_wazuh_reports_plugin.sh [folder repo]
#
#  Memasang plugin server-only wazuh/plugin/gardaReports ke
#  /usr/share/wazuh-dashboard/plugins/gardaReports. Hasilnya halaman
#      https://<alamat Wazuh>/api/garda-reports/
#  memakai login Wazuh yang sama; server Wazuh meneruskan permintaan ke
#  layanan laporan di Raspberry Pi (http://100.67.145.12:5080) lewat
#  Tailscale, jadi browser tidak perlu alamat lain.
#
#  - Hanya wazuh-dashboard yang direstart (±1-2 menit UI tidak bisa dibuka).
#    wazuh-manager, indexer, dan Raspberry Pi tidak disentuh.
#  - Backup + rollback.sh di /var/backups/garda-wazuh-reports-<waktu>/.
#    Bila dashboard tidak kembali sehat dalam 4 menit -> ROLLBACK otomatis.
#  - Setelah upgrade Wazuh, jalankan skrip ini lagi (versi plugin harus
#    sama persis dengan versi OpenSearch Dashboards).
# =====================================================================
set -euo pipefail
trap '' HUP

REPO="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
SRC="$REPO/wazuh/plugin/gardaReports"
OSD=/usr/share/wazuh-dashboard
DST=$OSD/plugins/gardaReports
YML=/etc/wazuh-dashboard/opensearch_dashboards.yml
TS="$(date +%Y%m%d-%H%M%S)"
B=/var/backups/garda-wazuh-reports-$TS
PI_URL="${GARDA_PI_REPORTS_URL:-http://100.67.145.12:5080/}"

say()  { echo -e "\n== $*"; }
ok()   { echo "  [OK] $*"; }
warn() { echo "  [!]  $*"; }
die()  { echo "  [GAGAL] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "jalankan dengan sudo"
[ -d "$OSD/plugins" ] || die "Wazuh Dashboard tidak ditemukan di $OSD"
for f in opensearch_dashboards.json server/index.js server/page.html server/app.js; do
  [ -f "$SRC/$f" ] || die "tidak ada $SRC/$f"
done

say "Cek awal"
# Versi OSD: ambil dari plugin bawaan yang sudah terpasang (paling pasti cocok).
OSD_VER="$(python3 - "$OSD" <<'PY'
import glob, json, sys
for p in sorted(glob.glob(sys.argv[1] + "/plugins/*/opensearch_dashboards.json")):
    if "/gardaReports/" in p:
        continue
    try:
        v = json.load(open(p)).get("opensearchDashboardsVersion")
    except Exception:
        continue
    if v:
        print(v); break
PY
)"
[ -n "$OSD_VER" ] || OSD_VER="$(python3 -c "import json;print(json.load(open('$OSD/package.json'))['version'])")"
[ -n "$OSD_VER" ] || die "versi OpenSearch Dashboards tidak terbaca"
ok "OpenSearch Dashboards $OSD_VER"
PORT="$( (awk -F: '/^[[:space:]]*server.port/{gsub(/[ "\x27]/,"",$2);print $2}' "$YML" 2>/dev/null || true) | head -1)"
PORT="${PORT:-443}"
ok "port dashboard $PORT"
node_bin="$OSD/node/bin/node"; [ -x "$node_bin" ] || node_bin="$(command -v node || true)"
if [ -n "$node_bin" ]; then "$node_bin" --check "$SRC/server/index.js" || die "syntax error di server/index.js"; ok "syntax plugin lolos"; fi
if curl -fsS -m 5 "${PI_URL%/}/healthz" >/dev/null 2>&1; then
  ok "VM bisa menjangkau Pi ($PI_URL)"
else
  warn "VM belum bisa menjangkau $PI_URL (halaman tetap terpasang, tapi unduhan gagal sampai Pi/Tailscale menyala)"
fi

say "Backup ke $B"
install -d -m 700 "$B"
if [ -d "$DST" ]; then cp -a "$DST" "$B/gardaReports"; echo 1 > "$B/existed"; else echo 0 > "$B/existed"; fi
cat > "$B/rollback.sh" <<ROLLBACK
#!/usr/bin/env bash
# Kembalikan plugin Laporan & Log ke kondisi sebelum $TS lalu restart wazuh-dashboard.
set -u
rm -rf "$DST"
if [ "\$(cat "$B/existed")" = 1 ]; then cp -a "$B/gardaReports" "$DST"; fi
systemctl restart wazuh-dashboard
echo "[ROLLBACK] selesai; tunggu 1-2 menit sampai Wazuh Dashboard bisa dibuka lagi."
ROLLBACK
chmod 700 "$B/rollback.sh"
ok "rollback: sudo bash $B/rollback.sh"

rollback_now() {
  warn "$1"
  journalctl -u wazuh-dashboard --since "-5 min" --no-pager 2>/dev/null | grep -iE "garda|error|fatal" | tail -15 || true
  warn "menjalankan rollback..."
  bash "$B/rollback.sh"
  exit 1
}

say "Pasang plugin"
rm -rf "$DST.new"
mkdir -p "$DST.new/server"
cp "$SRC/server/index.js" "$SRC/server/page.html" "$SRC/server/app.js" "$DST.new/server/"
sed "s/__OSD_VERSION__/$OSD_VER/" "$SRC/opensearch_dashboards.json" > "$DST.new/opensearch_dashboards.json"
sed "s/__OSD_VERSION__/$OSD_VER/" "$SRC/package.json" > "$DST.new/package.json"
printf '{ "piUrl": "%s" }\n' "$PI_URL" > "$DST.new/garda.json"
rm -rf "$DST"; mv "$DST.new" "$DST"
OWNER="$(stat -c %U:%G "$OSD/plugins")"
chown -R "$OWNER" "$DST"
find "$DST" -type d -exec chmod 755 {} +; find "$DST" -type f -exec chmod 644 {} +
ok "$DST ($OWNER)"

say "Restart wazuh-dashboard (UI tidak bisa dibuka ±1-2 menit)"
SINCE="$(date '+%Y-%m-%d %H:%M:%S')"
systemctl restart wazuh-dashboard
healthy=0
for _ in $(seq 1 80); do
  code="$(curl -sk -o /tmp/garda_hz.$$ -w '%{http_code}' -m 4 "https://127.0.0.1:$PORT/api/garda-reports/healthz" || true)"
  if [ "$code" = 200 ] && grep -q ok /tmp/garda_hz.$$ 2>/dev/null; then healthy=1; break; fi
  if [ "$code" = 401 ] || [ "$code" = 302 ]; then
    # Dashboard hidup tapi rute tanpa login ditolak plugin keamanan: cek log plugin.
    if journalctl -u wazuh-dashboard --since "$SINCE" --no-pager 2>/dev/null | grep -q "GARDA Laporan & Log siap"; then healthy=1; break; fi
  fi
  sleep 3
done
rm -f /tmp/garda_hz.$$
[ "$healthy" -eq 1 ] || rollback_now "Wazuh Dashboard tidak sehat dengan plugin baru dalam 4 menit"
if journalctl -u wazuh-dashboard --since "$SINCE" --no-pager 2>/dev/null | grep -iE "gardaReports.*(error|fail)" >/dev/null; then
  rollback_now "log menunjukkan error plugin gardaReports"
fi
ok "Wazuh Dashboard hidup, plugin gardaReports aktif"

cat <<DONE

==================================================================
 LAPORAN & LOG DI DALAM WAZUH TERPASANG
------------------------------------------------------------------
 Laptop  : https://localhost:8443/api/garda-reports/
 HP      : https://100.95.135.96/api/garda-reports/
 Tombol  : bar "Laporan & Log" di atas dashboard GARDA-IoT · SOC
 Login   : sama dengan login Wazuh
 ROLLBACK: sudo bash $B/rollback.sh
==================================================================
DONE
