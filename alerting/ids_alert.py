#!/usr/bin/env python3
"""
GARDA-IoT Wazuh Active Response (rule 100100) — mode cadangan
=============================================================
Sejak Fase 1, telegram_webhook.py (controller) adalah pengirim utama alert.
Skrip ini hanya mengirim alert bila controller TIDAK sehat (heartbeat basi)
dan case tersebut belum pernah dikirim. Dengan begitu:
- tidak ada pesan ganda,
- alert tetap terkirim bila controller mati,
- alert tidak lagi dibatalkan hanya karena IP penyerang "unknown"
  (temuan L4: 14 alert hilang karena ini).
"""
import hashlib
import ipaddress
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

sys.path.insert(0, "/opt/garda-iot")
try:
    from garda_observability import emit_event
except Exception:
    emit_event = None


ENV_FILE = "/etc/ids-telegram.env"
STATE_DIR = "/run/ids-response"
OUTBOX_DIR = "/var/lib/garda-iot/telegram/outbox"
HEARTBEAT_FILE = "/var/lib/garda-iot/telegram_heartbeat.json"
HEARTBEAT_MAX_AGE = 90
LOG_FILE = "/var/log/ids_active_response.log"


def load_env(path):
    config = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip().strip('"').strip("'")
    return config


CONFIG = load_env(ENV_FILE)
BOT_TOKEN = CONFIG["TELEGRAM_BOT_TOKEN"]
CHAT_ID = CONFIG["TELEGRAM_CHAT_ID"]
ATTACKER_IP = CONFIG.get("GARDA_ATTACKER_IP", "10.200.0.2")


def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] {message}\n")
    except OSError:
        pass


def event(name, case_id=None, **fields):
    if emit_event is None:
        return
    try:
        emit_event(name, case_id, source="active_response", **fields)
    except Exception:
        pass


def controller_alive():
    try:
        with open(HEARTBEAT_FILE, "r", encoding="utf-8") as f:
            hb = json.load(f)
        return time.time() - float(hb.get("unix", 0)) <= HEARTBEAT_MAX_AGE
    except (OSError, ValueError, TypeError):
        return False


def valid_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version == 4 and not addr.is_loopback and not addr.is_multicast
                and not addr.is_unspecified and not addr.is_reserved)
    except ValueError:
        return False


def make_case_id(alert):
    data = alert.get("data", {}) or {}
    persistent = data.get("case_id")
    if persistent and persistent != "unknown":
        return str(persistent)[:128]
    raw = f"{alert.get('id', '')}:{data.get('src_ip') or data.get('srcip') or ''}".encode()
    return hashlib.sha256(raw).hexdigest()[:12]


def case_path(case_id):
    safe = "".join(c for c in str(case_id) if c.isalnum() or c in "-_.")[:128]
    return os.path.join(STATE_DIR, f"case_{safe}.json")


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


def telegram_send(text, keyboard):
    params = {"chat_id": CHAT_ID, "text": text}
    if keyboard:
        params["reply_markup"] = json.dumps(keyboard)
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
        data=urllib.parse.urlencode(params).encode("utf-8"), method="POST",
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8"))


def process_alert(alert):
    rule = alert.get("rule", {}) or {}
    data = alert.get("data", {}) or {}
    agent = alert.get("agent", {}) or {}
    if str(rule.get("id")) != "100100":
        return

    case_id = make_case_id(alert)
    path = case_path(case_id)
    if os.path.exists(path):
        log(f"AR_SKIPPED_ALREADY_HANDLED case={case_id}")
        return
    if controller_alive():
        log(f"AR_SKIPPED_CONTROLLER_ALIVE case={case_id}")
        return

    src_ip = data.get("src_ip") or data.get("srcip") or "unknown"
    if src_ip != "unknown" and not valid_ip(src_ip):
        src_ip = "unknown"
    device_id = data.get("device") or data.get("device_id") or "unknown"
    rtt_ms = data.get("rtt_ms", "unknown")
    # Ringkasan XAI dari log teks, mis. "packet_rate:86,rtt_ms:9".
    xai_top = str(data.get("xai_top") or "")
    xai_parts = []
    for item in xai_top.split(",")[:3]:
        name, _, pct = item.partition(":")
        if name and pct.isdigit() and name.replace("_", "").isalnum():
            xai_parts.append(f"{name} {pct}%")
    can_ignore = src_ip == ATTACKER_IP

    case = {
        "case_id": case_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "src_ip": src_ip, "rtt_ms": rtt_ms, "device_id": device_id,
        "rule_id": str(rule.get("id", "")), "rule_level": rule.get("level"),
        "alert_id": alert.get("id", ""), "agent_name": agent.get("name", ""),
        "status": "PENDING" if can_ignore else "NOTIFY_ONLY",
        "message_id": None, "queued": True, "sender": "active_response",
    }
    save_json(path, case)

    keyboard = None
    if can_ignore:
        keyboard = {"inline_keyboard": [[{
            "text": "🟡 IGNORE — SKIP AUTO-BLOCK", "callback_data": f"ids:ignore:{case_id}",
        }]]}
    text = (
        "🚨 WAZUH IDS ALERT (jalur cadangan)\n\n"
        "⚠️ CONFIRMED DoS ATTACK\n\n"
        f"Case      : {case_id}\n"
        f"Device    : {device_id}\n"
        f"Source IP : {src_ip}\n"
        f"RTT       : {rtt_ms} ms\n"
        + (f"Alasan XAI: {', '.join(xai_parts)}\n" if xai_parts else "")
        + f"Rule ID   : {rule.get('id')}  Level: {rule.get('level')}\n"
        f"Agent     : {agent.get('name')}\n\n"
        + ("Tekan IGNORE untuk menahan Auto Block pada siklus ini:" if can_ignore
           else "IP penyerang belum teridentifikasi; tidak ada Auto Block/IGNORE.")
    )

    try:
        result = telegram_send(text, keyboard)
        if result.get("ok"):
            case["message_id"] = result["result"]["message_id"]
            case["sent_unix"] = time.time()
            save_json(path, case)
            log(f"ALERT_SENT case={case_id} ip={src_ip} message={case['message_id']} sender=ar")
            event("TELEGRAM_ALERT_SENT", case_id, src_ip=src_ip,
                  telegram_message_id=case["message_id"], sender="active_response")
            return
        error = result.get("description", "not ok")
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"

    # Gagal kirim: titipkan ke outbox supaya controller mengirim saat hidup lagi.
    log(f"TELEGRAM_ERROR case={case_id} error={error} -> outbox")
    item = {
        "id": f"{int(time.time() * 1000)}-{uuid.uuid4().hex[:6]}", "kind": "alert",
        "case_id": case_id, "text": text, "keyboard": keyboard,
        "reply_to_case": None, "edit_case": None,
        "created_unix": time.time(), "attempts": 1, "next_try_unix": 0,
    }
    try:
        save_json(os.path.join(OUTBOX_DIR, f"{item['id']}.json"), item)
    except OSError as exc:
        log(f"OUTBOX_ERROR {exc}")
    event("TELEGRAM_ALERT_DEFERRED", case_id, src_ip=src_ip, detail=str(error)[:300])


def main():
    line = sys.stdin.readline().strip()
    if not line:
        return
    try:
        message = json.loads(line)
    except json.JSONDecodeError:
        log("INVALID_JSON")
        return
    if message.get("command") != "add":
        return
    alert = (message.get("parameters", {}) or {}).get("alert", {})
    if alert:
        process_alert(alert)


if __name__ == "__main__":
    main()
