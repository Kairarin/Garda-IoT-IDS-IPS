#!/usr/bin/env bash
# GARDA-IoT · memuat table akuntansi gerbang (inet garda_gw) untuk dataset v2.
# Hanya counter (policy accept, tanpa drop). Aman dijalankan ulang: hanya table
# miliknya sendiri yang dihapus lalu dibuat lagi (tidak ada "flush ruleset").
# Jalankan di Raspberry Pi:  sudo ./deploy/scripts/setup_gateway.sh
set -euo pipefail

ENV_FILE="${GARDA_ENV_FILE:-/etc/garda-iot/garda.env}"
[ -f "$ENV_FILE" ] && set -a && . "$ENV_FILE" && set +a
: "${GARDA_ESP32_IP:?GARDA_ESP32_IP belum diatur di $ENV_FILE}"
case "${GARDA_GATEWAY_METER:-1}" in 0|false|no|off) echo "[--] GARDA_GATEWAY_METER=0: table garda_gw tidak dimuat"; exit 0;; esac

DIR="$(cd "$(dirname "$0")/.." && pwd)"
TEMPLATE="$DIR/nftables/garda_gw.nft.template"
OUT="/etc/garda-iot/garda_gw.nft"

if [ "$(id -u)" -ne 0 ]; then echo "Jalankan dengan sudo." >&2; exit 1; fi
mkdir -p /etc/garda-iot
sed -e "s/__ESP32_IP__/${GARDA_ESP32_IP}/g" -e "s/__PI_PORT__/${GARDA_PORT:-5000}/g" "$TEMPLATE" > "$OUT"
nft -c -f "$OUT"
nft list table inet garda_gw >/dev/null 2>&1 && nft delete table inet garda_gw
nft -f "$OUT"
echo "[OK] Table inet garda_gw dimuat dari $OUT (ESP32 ${GARDA_ESP32_IP})"
