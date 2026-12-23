#!/usr/bin/env bash
# =====================================================================
#  GARDA-IoT · pasang dataset v2 di Pi (TAHAP 1: kode + alat, jaringan belum pindah)
# ---------------------------------------------------------------------
#  sudo bash deploy_dataset_v2_pi.sh <repo>
#  <repo> berisi edge-server/ dan deploy/ (scripts, nftables, systemd), plus
#  file rahasia di <repo>/secrets/{telemetry.key, ap.psk} (dihapus setelah dipasang).
#
#  1. Cek: compile + import, IDS NORMAL, tidak ada uji DoS.
#  2. Backup semua file yang diganti + rollback.sh di /var/backups/garda-v2-pi-<waktu>/
#  3. Pasang: server.py + modul baru (garda_gateway, garda_seqguard,
#     garda_benign_client), skrip deploy ke /opt/garda-iot/deploy, unit systemd
#     (garda-net diperbarui; garda-dhcp/garda-benign/garda-netem BELUM dinyalakan),
#     alat garda-ap / garda-netem / garda-session / garda-cek-data.
#     Kunci HMAC dipasang sebagai telemetry.key.pending: BELUM berlaku sampai
#     "garda-ap apply" (firmware lama tanpa tanda tangan tetap diterima sampai itu).
#  4. Restart garda-net (counter gerbang + namespace ids-benign), garda-ids,
#     garda-reports; cek sehat -> ROLLBACK OTOMATIS bila gagal.
#  Tidak menyentuh nftables.service.
# =====================================================================
set -euo pipefail
trap '' HUP

REPO="${1:?pakai: sudo bash deploy_dataset_v2_pi.sh <repo>}"
LIVE=/home/zidan/ids_server
OPT=/opt/garda-iot
VENV_PY=$LIVE/venv/bin/python
TS="$(date +%Y%m%d-%H%M%S)"
B=/var/backups/garda-v2-pi-$TS
ENVF=/etc/garda-iot/garda.env
E="$REPO/edge-server"
D="$REPO/deploy"

say()  { echo -e "\n== $*"; }
ok()   { echo "  [OK] $*"; }
die()  { echo "  [GAGAL] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "jalankan dengan sudo"
EDGE_FILES=(server.py garda_observability.py garda_gateway.py garda_seqguard.py garda_benign_client.py)
for f in "${EDGE_FILES[@]}"; do [ -f "$E/$f" ] || die "tidak ada $E/$f"; done
for f in scripts/setup_namespace.sh scripts/setup_nftables.sh scripts/setup_gateway.sh scripts/setup_benign_ns.sh \
         scripts/setup_ap_nat.sh scripts/garda-ap scripts/garda-netem scripts/garda-session scripts/garda-cek-data \
         nftables/ids_ips_auto.nft.template nftables/garda_gw.nft.template \
         systemd/garda-net.service systemd/garda-dhcp.service systemd/garda-benign.service systemd/garda-netem.service; do
  [ -f "$D/$f" ] || die "tidak ada $D/$f"
done
[ -s "$REPO/secrets/telemetry.key" ] || die "tidak ada $REPO/secrets/telemetry.key"
[ -s "$REPO/secrets/ap.psk" ] || die "tidak ada $REPO/secrets/ap.psk"

# ---------- 1. Cek awal ----------
say "Cek awal"
for f in "${EDGE_FILES[@]}"; do sudo -u zidan "$VENV_PY" -m py_compile "$E/$f" || die "syntax error $f"; done
for f in garda-netem garda-session garda-cek-data; do /usr/bin/python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$D/scripts/$f" || die "syntax error $f"; done
for f in garda-ap setup_gateway.sh setup_benign_ns.sh setup_ap_nat.sh; do bash -n "$D/scripts/$f" || die "syntax error $f"; done
(cd "$E" && sudo -u zidan "$VENV_PY" -c "import garda_gateway, garda_seqguard") || die "import modul baru gagal"
sed -e "s/__ESP32_IP__/192.0.2.1/g" -e "s/__PI_PORT__/5000/g" "$D/nftables/garda_gw.nft.template" > /tmp/garda_gw.check.nft
nft -c -f /tmp/garda_gw.check.nft || die "template garda_gw tidak valid"; rm -f /tmp/garda_gw.check.nft
ok "compile + import + nft -c lolos"

STATUS="$(curl -s -m 5 http://127.0.0.1:5000/status || true)"
[ -n "$STATUS" ] || die "server lama tidak menjawab /status"
IDS_STATE="$(echo "$STATUS" | /usr/bin/python3 -c 'import sys,json; print(json.load(sys.stdin).get("ids_state"))')"
LABEL="$(echo "$STATUS" | /usr/bin/python3 -c 'import sys,json; print(json.load(sys.stdin).get("current_label"))')"
[ "$LABEL" != "dos" ] || die "label 'dos' (uji serangan berjalan); coba lagi nanti"
for i in $(seq 1 30); do
  [ "$IDS_STATE" = "NORMAL" ] && break
  sleep 2
  IDS_STATE="$(curl -s -m 5 http://127.0.0.1:5000/status | /usr/bin/python3 -c 'import sys,json; print(json.load(sys.stdin).get("ids_state"))' || echo '?')"
done
[ "$IDS_STATE" = "NORMAL" ] || die "IDS tidak NORMAL ($IDS_STATE); restart ditunda"
ok "IDS NORMAL, label=$LABEL"

# ---------- 2. Backup + rollback ----------
say "Backup ke $B"
install -d -m 700 "$B/files"
: > "$B/existed.txt"; : > "$B/created.txt"
TARGETS=()
for f in "${EDGE_FILES[@]}"; do TARGETS+=("$LIVE/$f"); done
TARGETS+=("$OPT/garda_observability.py" "$OPT/garda_gateway.py" "$OPT/garda_seqguard.py" "$OPT/garda_benign_client.py"
          "$OPT/deploy/scripts/setup_gateway.sh" "$OPT/deploy/scripts/setup_benign_ns.sh" "$OPT/deploy/scripts/setup_ap_nat.sh"
          "$OPT/deploy/nftables/garda_gw.nft.template"
          /etc/systemd/system/garda-net.service /etc/systemd/system/garda-dhcp.service
          /etc/systemd/system/garda-benign.service /etc/systemd/system/garda-netem.service
          /usr/local/sbin/garda-ap /usr/local/sbin/garda-netem /usr/local/bin/garda-session /usr/local/bin/garda-cek-data
          /etc/garda-iot/telemetry.key /etc/garda-iot/telemetry.key.pending /etc/garda-iot/ap.psk "$ENVF")
for p in "${TARGETS[@]}"; do
  if [ -e "$p" ]; then mkdir -p "$B/files$(dirname "$p")"; cp -a "$p" "$B/files$p"; echo "$p" >> "$B/existed.txt"
  else echo "$p" >> "$B/created.txt"; fi
done
cat > "$B/rollback.sh" <<ROLLBACK
#!/usr/bin/env bash
# Kembalikan Pi ke kondisi sebelum dataset v2 tahap 1 ($TS).
# Bila jaringan sudah dipindah (garda-ap apply), jalankan dulu: sudo garda-ap rollback
set -u
B="$B"
systemctl disable --now garda-benign.service garda-netem.service garda-dhcp.service >/dev/null 2>&1 || true
tc qdisc del dev wlan0 root >/dev/null 2>&1 || true
nft delete table inet garda_gw >/dev/null 2>&1 || true
ip netns del ids-benign >/dev/null 2>&1 || true
ip link del veth-ben-host >/dev/null 2>&1 || true
while read -r p; do [ -n "\$p" ] && rm -f "\$p"; done < "\$B/created.txt"
while read -r p; do [ -n "\$p" ] && cp -a "\$B/files\$p" "\$p"; done < "\$B/existed.txt"
systemctl daemon-reload
systemctl restart garda-net.service
systemctl restart garda-ids.service garda-reports.service
for i in \$(seq 1 45); do curl -s -m 3 http://127.0.0.1:5000/status >/dev/null && break; sleep 2; done
systemctl is-active garda-ids.service garda-net.service
echo "[ROLLBACK] selesai: file sebelum $TS sudah kembali."
ROLLBACK
chmod 700 "$B/rollback.sh"
ok "backup $(wc -l < "$B/existed.txt") file, rollback: sudo bash $B/rollback.sh"

# ---------- 3. Pasang ----------
say "Pasang file"
install -o zidan -g zidan -m 644 "${EDGE_FILES[@]/#/$E/}" "$LIVE/"
install -o root -g zidan -m 644 "$E/garda_observability.py" "$E/garda_gateway.py" "$E/garda_seqguard.py" \
        "$E/garda_benign_client.py" "$OPT/"
install -d -o root -g zidan -m 755 "$OPT/deploy/scripts" "$OPT/deploy/nftables"
install -o root -g root -m 755 "$D/scripts/setup_gateway.sh" "$D/scripts/setup_benign_ns.sh" "$D/scripts/setup_ap_nat.sh" \
        "$OPT/deploy/scripts/"
install -o root -g root -m 644 "$D/nftables/garda_gw.nft.template" "$OPT/deploy/nftables/"
install -o root -g root -m 644 "$D/systemd/garda-net.service" "$D/systemd/garda-dhcp.service" \
        "$D/systemd/garda-benign.service" "$D/systemd/garda-netem.service" /etc/systemd/system/
install -o root -g root -m 755 "$D/scripts/garda-ap" "$D/scripts/garda-netem" /usr/local/sbin/
install -o root -g root -m 755 "$D/scripts/garda-session" "$D/scripts/garda-cek-data" /usr/local/bin/
install -o root -g zidan -m 640 "$REPO/secrets/telemetry.key" /etc/garda-iot/telemetry.key.pending
install -o root -g root -m 600 "$REPO/secrets/ap.psk" /etc/garda-iot/ap.psk
shred -u "$REPO/secrets/telemetry.key" "$REPO/secrets/ap.psk" 2>/dev/null || rm -f "$REPO/secrets/telemetry.key" "$REPO/secrets/ap.psk"
# Sampai jaringan dipindah, data firmware lama ditulis ke file terpisah (bukan dataset v2).
if grep -q '^GARDA_CSV_FILE=' "$ENVF"; then sed -i "s|^GARDA_CSV_FILE=.*|GARDA_CSV_FILE=$LIVE/dataset_v1fw_v2schema.csv|" "$ENVF"
else printf '# Dataset v2 (%s): file CSV aktif; garda-ap apply mengganti ke dataset_v2_realtime_log.csv\nGARDA_CSV_FILE=%s\n' "$TS" "$LIVE/dataset_v1fw_v2schema.csv" >> "$ENVF"; fi
systemctl daemon-reload
ok "file terpasang (kunci HMAC menunggu di telemetry.key.pending)"

# ---------- 4. Restart + cek sehat ----------
say "Restart garda-net (counter gerbang + namespace ids-benign)"
systemctl restart garda-net.service || { echo "  [GAGAL] garda-net; ROLLBACK OTOMATIS"; journalctl -u garda-net -n 30 --no-pager || true; bash "$B/rollback.sh"; exit 1; }
nft list table inet garda_gw >/dev/null && ok "table inet garda_gw aktif" || echo "  [!!] table garda_gw tidak ada (GARDA_GATEWAY_METER=0?)"
ip netns list | grep -qw ids-benign && ok "namespace ids-benign siap"

say "Restart garda-ids"
T0=$(date +%s)
systemctl restart garda-ids.service
HEALTHY=0
for i in $(seq 1 45); do
  if R="$(curl -s -m 3 http://127.0.0.1:5000/status)" && echo "$R" | /usr/bin/python3 -c '
import sys, json
d = json.load(sys.stdin)
assert d.get("ml_ready") is True and "telemetry_auth" in d and "gateway" in d
' 2>/dev/null; then HEALTHY=1; break; fi
  sleep 2
done
if [ "$HEALTHY" -ne 1 ]; then
  echo "  [GAGAL] server baru tidak sehat; ROLLBACK OTOMATIS"
  journalctl -u garda-ids -n 30 --no-pager || true
  bash "$B/rollback.sh"; exit 1
fi
ok "garda-ids sehat dalam $(( $(date +%s) - T0 )) detik"
systemctl restart garda-reports.service || true
sleep 6
curl -s -m 3 http://127.0.0.1:5000/status | /usr/bin/python3 -c '
import sys, json
d = json.load(sys.stdin); g = d.get("gateway", {})
print("  gerbang: gw_ok=%s gw_pps=%s  | HMAC aktif=%s" % (g.get("gw_ok"), g.get("gw_pps"), d["telemetry_auth"]["hmac_enabled"]))'
echo
echo "SELESAI tahap 1. Berikutnya: sudo garda-ap check  lalu  sudo garda-ap apply"
echo "Rollback tahap 1: sudo bash $B/rollback.sh"
