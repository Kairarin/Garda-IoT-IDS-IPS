#!/usr/bin/env bash
# GARDA-IoT · NAT untuk klien access point GARDA-EDGE (HP/laptop saat skenario
# "WiFi sibuk") supaya bisa ke internet lewat eth0. ESP32 sendiri tidak perlu.
# Hanya table miliknya sendiri (ip garda_ap_nat); aman dijalankan ulang.
set -euo pipefail
AP_NET="${GARDA_AP_NET:-10.77.0.0/24}"
UPLINK="${GARDA_UPLINK_IF:-eth0}"
[ "$(id -u)" -eq 0 ] || { echo "Jalankan dengan sudo." >&2; exit 1; }
nft list table ip garda_ap_nat >/dev/null 2>&1 && nft delete table ip garda_ap_nat
nft -f - <<NFT
table ip garda_ap_nat {
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr ${AP_NET} oifname "${UPLINK}" masquerade
	}
}
NFT
sysctl -qw net.ipv4.ip_forward=1
echo "[OK] NAT ${AP_NET} -> ${UPLINK}"
