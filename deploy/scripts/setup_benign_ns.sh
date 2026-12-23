#!/usr/bin/env bash
# GARDA-IoT · namespace klien sah (ids-benign) untuk dataset v2.
# Klien rumah (garda_benign_client.py) berjalan di sini supaya lalu lintasnya
# lewat gerbang seperti perangkat lain (dihitung table garda_gw dengan IP
# sumbernya sendiri), terpisah dari namespace penguji (ids-attacker).
# Tanpa NAT: ESP32 memakai Pi sebagai gateway, jadi balasannya kembali lewat Pi.
# Aman dijalankan ulang. Jalankan di Raspberry Pi:  sudo ./deploy/scripts/setup_benign_ns.sh
set -euo pipefail

ENV_FILE="${GARDA_ENV_FILE:-/etc/garda-iot/garda.env}"
[ -f "$ENV_FILE" ] && set -a && . "$ENV_FILE" && set +a
case "${GARDA_BENIGN_NS:-1}" in 0|false|no|off) echo "[--] GARDA_BENIGN_NS=0: namespace ids-benign tidak dibuat"; exit 0;; esac

NS="ids-benign"
HOST_VETH="veth-ben-host"
NS_VETH="veth-ben-ns"
HOST_IP="${GARDA_BENIGN_HOST_IP:-10.200.1.1}"
CLIENT_IP="${GARDA_BENIGN_IP:-10.200.1.2}"

if [ "$(id -u)" -ne 0 ]; then echo "Jalankan dengan sudo." >&2; exit 1; fi

ip netns list | grep -qw "$NS" || ip netns add "$NS"
if ! ip link show "$HOST_VETH" >/dev/null 2>&1; then
  ip link add "$HOST_VETH" type veth peer name "$NS_VETH"
  ip link set "$NS_VETH" netns "$NS"
fi
ip addr replace "$HOST_IP/24" dev "$HOST_VETH"
ip link set "$HOST_VETH" up
ip netns exec "$NS" ip addr replace "$CLIENT_IP/24" dev "$NS_VETH"
ip netns exec "$NS" ip link set "$NS_VETH" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip route replace default via "$HOST_IP"
sysctl -qw net.ipv4.ip_forward=1
echo "[OK] Namespace $NS siap: klien sah $CLIENT_IP -> host $HOST_IP"
