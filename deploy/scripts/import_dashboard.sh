#!/usr/bin/env bash
# GARDA-IoT · impor ulang dashboard Wazuh saja (tanpa menyentuh rules/manager).
# Pakai di VM Wazuh:  sudo bash deploy/scripts/import_dashboard.sh
set -euo pipefail
# USANG: dashboard yang live adalah v3 (wazuh/dashboard-v3/). Skrip ini mengimpor
# v2 dengan id saved object yang sama sehingga akan menimpa v3.
if [ "${GARDA_IMPORT_V2_DASHBOARD:-0}" != 1 ]; then
  echo "[STOP] Skrip ini mengimpor dashboard v2 lama dan akan menimpa dashboard v3 yang live."
  echo "       Pakai wazuh/dashboard-v3/README.md. Paksa v2: GARDA_IMPORT_V2_DASHBOARD=1 sudo -E bash $0"
  exit 1
fi
NDJSON="$(cd "$(dirname "$0")/../.." && pwd)/wazuh/dashboard/garda_dashboard.ndjson"
URL="${GARDA_DASH_URL:-https://127.0.0.1}"
USER_="${GARDA_DASH_USER:-admin}"
read -r -s -p "Password '$USER_' Wazuh Dashboard: " PASS; echo
code=$(curl -sk -o /tmp/garda_import.json -w '%{http_code}' -u "$USER_:$PASS" \
       -H 'osd-xsrf: true' -X POST "$URL/api/saved_objects/_import?overwrite=true" --form "file=@$NDJSON")
if [ "$code" = 200 ] && grep -q '"success":true' /tmp/garda_import.json; then
  echo "[ OK ] Dashboard diimpor ulang. Muat ulang halaman browser."
else
  echo "[GAGAL] HTTP $code"; cat /tmp/garda_import.json; echo
fi
rm -f /tmp/garda_import.json
