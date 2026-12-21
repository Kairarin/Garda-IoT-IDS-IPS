#!/usr/bin/env python3
"""
GARDA-IoT · laporan kesehatan Wazuh Manager ke Raspberry Pi (Fase 1).

Dijalankan oleh garda-manager-health.timer setiap 10 detik. Versi lama bisa
menggantung sehingga timer berhenti (temuan L13); versi ini memberi batas
waktu pada setiap langkah dan selalu selesai < 15 detik.

Konfigurasi: /etc/garda-iot/manager-health.env
  GARDA_HEALTH_URL=http://<IP-Pi>:5000/garda/api/manager-health
  GARDA_HEALTH_TOKEN=<isi /etc/garda-iot/manager-health.token di Pi>
"""
import json
import os
import subprocess
import urllib.request

URL = os.environ.get("GARDA_HEALTH_URL", "")
TOKEN = os.environ.get("GARDA_HEALTH_TOKEN", "")
ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"


def unit_status(unit):
    try:
        r = subprocess.run(["systemctl", "is-active", unit], capture_output=True,
                           text=True, timeout=4, check=False)
        state = r.stdout.strip()
    except Exception:
        return "UNKNOWN"
    if state == "active":
        return "ACTIVE"
    if state == "failed":
        return "FAILED"
    if state in ("inactive", "deactivating", "activating"):
        return "INACTIVE"
    return "UNKNOWN"


def main():
    if not URL or not TOKEN:
        print("GARDA_HEALTH_URL/GARDA_HEALTH_TOKEN belum diatur")
        return 0
    try:
        last_alert = os.path.getmtime(ALERTS_FILE)
    except OSError:
        last_alert = None
    payload = {
        "wazuh_manager_status": unit_status("wazuh-manager"),
        "wazuh_indexer_status": unit_status("wazuh-indexer"),
        "filebeat_status": unit_status("filebeat"),
        "last_wazuh_alert_epoch": last_alert,
    }
    req = urllib.request.Request(
        URL, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "X-GARDA-Health-Token": TOKEN},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
    except Exception as exc:  # Pi mati/tidak terjangkau bukan error fatal
        print(f"laporan gagal: {type(exc).__name__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
