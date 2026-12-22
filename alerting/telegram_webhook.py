#!/usr/bin/env python3
"""
GARDA-IoT Telegram controller v2
================================
Berjalan di Raspberry Pi sebagai layanan systemd (telegram-webhook.service).

Perubahan dari v1:
- Controller ini sekarang PENGIRIM UTAMA alert. Ia membaca event
  DOS_CONFIRMED langsung dari /var/log/garda-iot/events.jsonl, jadi alert
  tetap terkirim walaupun Wazuh manager (laptop) mati. Active Response Wazuh
  (ids_alert.py) hanya menjadi cadangan.
- Antrian (outbox) di disk + retry dengan backoff: pesan tidak hilang saat
  internet putus sebentar (temuan L4: hanya 36 dari 53 alert terkirim).
- Alert tetap dikirim walaupun IP penyerang belum diketahui (tanpa tombol
  IGNORE), bukan dibatalkan.
- Pesan lanjutan (reply) saat Auto Block, blokir diperpanjang, blokir
  berakhir, dan pemulihan selesai.
- Heartbeat ke /var/lib/garda-iot/telegram_heartbeat.json (dibaca dashboard
  dan ids_alert.py).
- IGNORE memakai token operator, bukan token skrip serangan.
- Error polling dicatat dengan batas frekuensi.

Tambahan v3 (fitur 1-3):
- Alert DoS memuat alasan deteksi (XAI, nilai SHAP RF+XGB) dan teknik
  MITRE ATT&CK (T0814 ICS, T1499.002 Enterprise) dari event DOS_CONFIRMED.
- Pesan Auto Block menyebut durasi bertingkat (pelanggaran ke-n) dan D3FEND.
- Event lama tanpa field baru tetap diformat seperti sebelumnya.
"""
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

sys.path.insert(0, "/opt/garda-iot")
try:
    from garda_observability import emit_event, read_telemetry
except Exception:  # controller tetap jalan walau modul observability tidak ada
    emit_event = None
    read_telemetry = None


ENV_FILE = os.environ.get("IDS_TELEGRAM_ENV", "/etc/ids-telegram.env")
STATE_DIR = "/run/ids-response"                 # file case (kompatibel v1)
DATA_DIR = "/var/lib/garda-iot/telegram"        # outbox + offset (persisten)
OUTBOX_DIR = os.path.join(DATA_DIR, "outbox")
OFFSET_FILE = os.path.join(DATA_DIR, "events_offset.json")
HEARTBEAT_FILE = "/var/lib/garda-iot/telegram_heartbeat.json"
EVENTS_FILE = "/var/log/garda-iot/events.jsonl"
LOG_FILE = "/var/log/ids_telegram_controller.log"

DECISION_TIMEOUT = 60
POLL_TIMEOUT = 25            # long polling Telegram
HTTP_TIMEOUT = 35
MAX_RETRY_AGE = 6 * 3600     # pesan yang gagal >6 jam dibuang (dicatat)
ERROR_LOG_INTERVAL = 60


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
CHAT_ID = int(CONFIG["TELEGRAM_CHAT_ID"])
IDS_URL = CONFIG.get("GARDA_IDS_URL", "http://127.0.0.1:5000")
OPERATOR_TOKEN_FILE = CONFIG.get("GARDA_OPERATOR_TOKEN_FILE", "/etc/garda-iot/operator.token")
LEGACY_TOKEN_FILE = CONFIG.get("GARDA_IDS_TOKEN_PATH", "/home/zidan/ids_server/.ids_test_token")
ATTACKER_IP = CONFIG.get("GARDA_ATTACKER_IP", "10.200.0.2")
FOLLOWUPS = CONFIG.get("GARDA_TELEGRAM_FOLLOWUPS", "1").lower() in ("1", "true", "yes", "on")

API_BASE = CONFIG.get("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")
API_URL = f"{API_BASE}/bot{BOT_TOKEN}"

_state_lock = threading.Lock()
_health = {
    "started_unix": time.time(),
    "last_poll_ok_unix": None,
    "last_send_ok_unix": None,
    "last_error": None,
    "sent_total": 0,
    "failed_attempts": 0,
}
_last_error_log = {}


# ─────────────────────────── utilitas ────────────────────────────

def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] {message}\n")
    except OSError:
        pass


def log_error_limited(kind, message):
    now = time.time()
    if now - _last_error_log.get(kind, 0) >= ERROR_LOG_INTERVAL:
        _last_error_log[kind] = now
        log(f"{kind} {message}")
        event("TELEGRAM_POLL_ERROR" if kind == "GET_UPDATES_ERROR" else "TELEGRAM_ERROR",
              None, detail=str(message)[:300])


def event(name, case_id=None, **fields):
    if emit_event is None:
        return
    try:
        emit_event(name, case_id, source="telegram_controller", **fields)
    except Exception:
        pass


def atomic_write_json(path, data, mode=0o640):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def telegram_api(method, params, timeout=HTTP_TIMEOUT):
    encoded = urllib.parse.urlencode(params).encode()
    request = urllib.request.Request(f"{API_URL}/{method}", data=encoded, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        # Telegram mengirim JSON berisi deskripsi error; sembunyikan token di URL.
        try:
            body = json.loads(exc.read().decode())
        except Exception:
            body = {"ok": False, "description": f"HTTP {exc.code}"}
        body.setdefault("error_code", exc.code)
        return body


def write_heartbeat():
    with _state_lock:
        hb = dict(_health)
    hb["unix"] = time.time()
    hb["at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    try:
        hb["outbox_pending"] = len([f for f in os.listdir(OUTBOX_DIR) if f.endswith(".json")])
    except OSError:
        hb["outbox_pending"] = None
    try:
        atomic_write_json(HEARTBEAT_FILE, hb, mode=0o644)
    except OSError:
        pass


# ─────────────────────────── case ────────────────────────────

def case_path(case_id):
    safe = "".join(c for c in str(case_id) if c.isalnum() or c in "-_.")[:128]
    return os.path.join(STATE_DIR, f"case_{safe}.json")


def load_case(case_id):
    return read_json(case_path(case_id))


def save_case(case):
    atomic_write_json(case_path(case["case_id"]), case)


def list_cases():
    if not os.path.isdir(STATE_DIR):
        return []
    cases = []
    for filename in os.listdir(STATE_DIR):
        if filename.startswith("case_") and filename.endswith(".json"):
            case = read_json(os.path.join(STATE_DIR, filename))
            if isinstance(case, dict) and case.get("case_id"):
                cases.append(case)
    return cases


# ─────────────────────────── outbox ────────────────────────────

def enqueue(kind, case_id, text, keyboard=None, reply_to_case=None, edit_case=None):
    """Simpan pesan ke outbox; sender thread yang mengirim + retry."""
    item = {
        "id": f"{int(time.time() * 1000)}-{uuid.uuid4().hex[:6]}",
        "kind": kind,
        "case_id": case_id,
        "text": text,
        "keyboard": keyboard,
        "reply_to_case": reply_to_case,
        "edit_case": edit_case,
        "created_unix": time.time(),
        "attempts": 0,
        "next_try_unix": 0,
    }
    atomic_write_json(os.path.join(OUTBOX_DIR, f"{item['id']}.json"), item)
    return item


def _send_item(item):
    params = {"chat_id": CHAT_ID, "text": item["text"]}
    if item.get("keyboard"):
        params["reply_markup"] = json.dumps(item["keyboard"])

    if item.get("edit_case"):
        case = load_case(item["edit_case"]) or {}
        if not case.get("message_id"):
            return {"ok": True, "skipped": True}
        params["message_id"] = case["message_id"]
        result = telegram_api("editMessageText", params)
        if not result.get("ok") and "not modified" in str(result.get("description", "")):
            return {"ok": True}
        return result

    if item.get("reply_to_case"):
        case = load_case(item["reply_to_case"]) or {}
        if case.get("message_id"):
            params["reply_to_message_id"] = case["message_id"]
            params["allow_sending_without_reply"] = "true"
    return telegram_api("sendMessage", params)


def mark_alert_failed(item):
    if item.get("kind") == "alert" and item.get("case_id"):
        case = load_case(item["case_id"]) or {"case_id": item["case_id"]}
        case["alert_failed"] = True
        save_case(case)


def sender_loop():
    while True:
        try:
            names = sorted(f for f in os.listdir(OUTBOX_DIR) if f.endswith(".json"))
        except OSError:
            names = []
        now = time.time()
        for name in names:
            path = os.path.join(OUTBOX_DIR, name)
            item = read_json(path)
            if not isinstance(item, dict):
                os.replace(path, path + ".bad")
                continue
            if item.get("next_try_unix", 0) > now:
                continue
            if item.get("reply_to_case") or item.get("edit_case"):
                # Pesan lanjutan menunggu alert utamanya terkirim dulu (maks 10 menit).
                parent = load_case(item.get("reply_to_case") or item.get("edit_case")) or {}
                if (parent.get("queued") and not parent.get("message_id")
                        and not parent.get("alert_failed")
                        and now - item.get("created_unix", now) < 600):
                    continue
            if now - item.get("created_unix", now) > MAX_RETRY_AGE:
                log(f"TELEGRAM_GAVE_UP case={item.get('case_id')} kind={item.get('kind')}")
                mark_alert_failed(item)
                event("TELEGRAM_ALERT_FAILED", item.get("case_id"), kind=item.get("kind"),
                      result="GAVE_UP", attempts=item.get("attempts"))
                os.remove(path)
                continue
            try:
                result = _send_item(item)
                error = None if result.get("ok") else result.get("description", "not ok")
                retry_after = (result.get("parameters") or {}).get("retry_after")
                permanent = result.get("error_code") in (400, 403) and not retry_after
            except Exception as exc:
                result, error, retry_after, permanent = {}, f"{type(exc).__name__}: {exc}", None, False

            if error is None:
                os.remove(path)
                latency = round(time.time() - item["created_unix"], 2)
                with _state_lock:
                    _health["last_send_ok_unix"] = time.time()
                    _health["sent_total"] += 1
                message_id = (result.get("result") or {}).get("message_id") if isinstance(result.get("result"), dict) else None
                if item["kind"] == "alert" and item.get("case_id"):
                    case = load_case(item["case_id"]) or {}
                    case["message_id"] = message_id
                    case["sent_unix"] = time.time()
                    save_case(case)
                    log(f"ALERT_SENT case={item['case_id']} ip={case.get('src_ip', 'unknown')} "
                        f"message={message_id} attempts={item['attempts'] + 1} latency_s={latency}")
                    event("TELEGRAM_ALERT_SENT", item["case_id"], src_ip=case.get("src_ip"),
                          telegram_message_id=message_id, attempts=item["attempts"] + 1,
                          delivery_latency_seconds=latency, sender="controller")
                elif not result.get("skipped") and item["kind"] != "edit":
                    event("TELEGRAM_FOLLOWUP_SENT", item.get("case_id"), kind=item["kind"],
                          delivery_latency_seconds=latency)
                continue

            item["attempts"] = item.get("attempts", 0) + 1
            with _state_lock:
                _health["failed_attempts"] += 1
                _health["last_error"] = str(error)[:200]
            if permanent:
                log(f"TELEGRAM_FAILED case={item.get('case_id')} kind={item['kind']} error={error}")
                mark_alert_failed(item)
                event("TELEGRAM_ALERT_FAILED", item.get("case_id"), kind=item["kind"],
                      result="REJECTED", detail=str(error)[:300])
                os.remove(path)
                continue
            delay = float(retry_after) if retry_after else min(60, 2 ** min(item["attempts"], 6))
            item["next_try_unix"] = time.time() + delay
            atomic_write_json(path, item)
            log_error_limited("TELEGRAM_SEND_RETRY",
                              f"case={item.get('case_id')} attempt={item['attempts']} "
                              f"retry_in={delay:.0f}s error={error}")
        time.sleep(1)


# ─────────────────────────── pesan ────────────────────────────

def latest_telemetry():
    if read_telemetry is None:
        return {}
    try:
        rows = read_telemetry(limit=1)
        return rows[-1] if rows else {}
    except Exception:
        return {}


def fmt(value, unit=""):
    if value is None or value == "":
        return "-"
    return f"{value}{unit}"


def dur(seconds):
    """60 -> '60 detik', 600 -> '10 menit', 3600 -> '1 jam'."""
    try:
        s = int(round(float(seconds)))
    except (TypeError, ValueError):
        return "-"
    if s < 120:
        return f"{s} detik"
    if s < 3600:
        m, r = divmod(s, 60)
        return f"{m} menit" + (f" {r} detik" if r else "")
    h, r = divmod(s, 3600)
    return f"{h} jam" + (f" {r // 60} menit" if r // 60 else "")


XAI_LABELS = {"interval_ms": "interval", "rtt_ms": "RTT", "jitter_ms": "jitter", "packet_rate": "packet rate"}
XAI_UNITS = {"interval_ms": "ms", "rtt_ms": "ms", "jitter_ms": "ms", "packet_rate": "pps"}


def _num(feature, value):
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "?"
    return f"{v:.1f}" if feature == "packet_rate" else f"{v:.0f}"


def xai_lines(xai, max_items=3):
    """Baris alasan deteksi dari field 'xai' event DOS_CONFIRMED (SHAP).
    Event lama / tanpa penjelasan -> list kosong."""
    if not isinstance(xai, dict) or not isinstance(xai.get("features"), dict):
        return []
    feats = xai["features"]
    order = [f for f in str(xai.get("rank", "")).split(",") if f in feats] or list(feats)
    lines = []
    for f in order:
        info = feats.get(f) or {}
        try:
            share = float(info.get("share") or 0)
        except (TypeError, ValueError):
            continue
        if info.get("direction") != "dos" or share < 0.05:
            continue
        text = f"{XAI_LABELS.get(f, f)} {_num(f, info.get('value'))} {XAI_UNITS.get(f, '')}"
        extra = []
        if info.get("baseline") is not None:
            extra.append(f"normal ±{_num(f, info.get('baseline'))}")
        if info.get("ratio") is not None:
            try:
                r = float(info["ratio"])
                extra.append(f"{r:.0f}×" if r >= 10 else f"{r:.1f}×")
            except (TypeError, ValueError):
                pass
        if extra:
            text += " (" + " · ".join(extra) + ")"
        lines.append(f"{len(lines) + 1}. {text} — {share * 100:.0f}%")
        if len(lines) >= max_items:
            break
    return lines


def mitre_line(mitre):
    if not isinstance(mitre, dict):
        return None
    parts = []
    ics = mitre.get("ics") or {}
    ent = mitre.get("enterprise") or {}
    if ics.get("id"):
        parts.append(f"{ics['id']} {ics.get('technique', '')} (ICS · {ics.get('tactic', '')})".strip())
    if ent.get("id"):
        parts.append(f"{ent['id']} ({ent.get('tactic', 'Enterprise')})")
    return ("🎯 MITRE ATT&CK: " + " · ".join(parts)) if parts else None


def alert_text(case, tele):
    ip = case.get("src_ip") or "unknown"
    lines = [
        "🚨 GARDA-IoT — CONFIRMED DoS ATTACK",
        "",
        f"Case      : {case['case_id']}",
        f"Waktu     : {case.get('detected_at', '-')}",
        f"Device    : {case.get('device_id', 'unknown')}",
        f"Source IP : {ip}" + ("" if ip != "unknown" else " (belum teridentifikasi)"),
        f"Atribusi  : {fmt(tele.get('attribution'))}",
        "",
        f"Interval  : {fmt(tele.get('interval_ms'), ' ms')}",
        f"RTT       : {fmt(case.get('rtt_ms') or tele.get('rtt_ms'), ' ms')}",
        f"Jitter    : {fmt(tele.get('jitter_ms'), ' ms')}",
        f"Pkt rate  : {fmt(tele.get('packet_rate_pps'), ' /s')}",
        f"RF / XGB  : {case.get('rf_prediction', '-')} / {case.get('xgb_prediction', '-')}",
        f"IPS       : {fmt(tele.get('ips_counter'))}/{fmt(tele.get('ips_threshold'))}",
        "",
    ]
    xai = case.get("xai")
    reasons = xai_lines(xai)
    if reasons:
        lines.append(f"🧠 Alasan deteksi (XAI · SHAP, {xai.get('window_samples', '?')} sampel):")
        lines += reasons
        try:
            lines.append(f"Keyakinan P(DoS): RF {float(xai['p_dos_rf']):.2f} · "
                         f"XGB {float(xai['p_dos_xgb']):.2f}")
        except (KeyError, TypeError, ValueError):
            pass
        lines.append("")
    mline = mitre_line(case.get("mitre"))
    if mline:
        lines += [mline, ""]
    if ip == ATTACKER_IP:
        lines += [
            f"⏳ Decision window: {DECISION_TIMEOUT} detik",
            "Tanpa respons → IPS tetap Auto Block saat threshold tercapai.",
            "Tekan IGNORE untuk menahan Auto Block pada siklus ini:",
        ]
    else:
        lines += ["IP penyerang tidak dikenali IPS, jadi tidak ada Auto Block/IGNORE.",
                  "Periksa jaringan secara manual."]
    return "\n".join(lines)


def handle_dos_confirmed(ev):
    case_id = ev.get("case_id")
    if not case_id:
        return
    existing = load_case(case_id)
    if existing and (existing.get("message_id") or existing.get("queued")):
        return  # sudah dikirim (oleh controller atau Active Response)
    tele = latest_telemetry()
    src_ip = ev.get("src_ip") or tele.get("src_ip") or "unknown"
    case = existing or {}
    case.update({
        "case_id": case_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "detected_at": ev.get("timestamp"),
        "src_ip": src_ip,
        "rtt_ms": ev.get("rtt_ms"),
        "rf_prediction": ev.get("rf_prediction"),
        "xgb_prediction": ev.get("xgb_prediction"),
        "device_id": ev.get("device_id", "unknown"),
        "xai": ev.get("xai") if isinstance(ev.get("xai"), dict) else None,
        "xai_reason": ev.get("xai_reason"),
        "mitre": ev.get("mitre") if isinstance(ev.get("mitre"), dict) else None,
        "status": "PENDING" if src_ip == ATTACKER_IP else "NOTIFY_ONLY",
        "message_id": case.get("message_id"),
        "queued": True,
        "sender": "controller",
    })
    save_case(case)
    keyboard = None
    if src_ip == ATTACKER_IP:
        keyboard = {"inline_keyboard": [[{
            "text": "🟡 IGNORE — SKIP AUTO-BLOCK",
            "callback_data": f"ids:ignore:{case_id}",
        }]]}
    enqueue("alert", case_id, alert_text(case, tele), keyboard)
    log(f"ALERT_QUEUED case={case_id} ip={src_ip}")


def auto_block_text(e):
    text = (f"🔒 AUTO BLOCK aktif\nIP {e.get('src_ip')} → {e.get('target_ip')} "
            f"diblokir {dur(e.get('block_duration_seconds'))} (diperpanjang selama "
            f"serangan berlanjut).")
    strike = e.get("offender_strike")
    if strike:
        window = e.get("offender_window_hours")
        window_txt = f"{float(window):g} jam" if window not in (None, "") else "jendela catatan"
        if int(strike) > 1:
            text += (f"\n⚠️ Pelaku berulang: pelanggaran ke-{strike} dalam {window_txt}, "
                     f"durasi blokir dinaikkan.")
        else:
            text += f"\nPelanggaran ke-1 dalam {window_txt}."
        if e.get("next_block_seconds"):
            text += f" Bila menyerang lagi: {dur(e.get('next_block_seconds'))}."
    d3 = e.get("d3fend")
    if isinstance(d3, dict) and d3.get("id"):
        text += f"\n🛡️ D3FEND: {d3['id']} {d3.get('technique', '')}"
    text += f"\nIPS counter: {e.get('ips_counter')}"
    return text


FOLLOWUP_TEXT = {
    "AUTO_BLOCK": auto_block_text,
    "AUTO_BLOCK_FAILED": lambda e: f"❌ AUTO BLOCK GAGAL ({e.get('detail')}). Periksa nftables di Pi.",
    "BLOCK_EXTENDED": lambda e: (f"⏱️ Blokir diperpanjang: penyerang masih mengirim "
                                 f"{e.get('dropped_pps')} paket/detik (umur blokir "
                                 f"{e.get('block_age_seconds')} detik"
                                 + (f", timeout baru {dur(e.get('new_timeout_seconds'))}"
                                    if e.get('new_timeout_seconds') else "")
                                 + ")."),
    "BLOCK_EXPIRED": lambda e: (f"🔓 Blokir berakhir setelah "
                                f"{dur(e.get('observed_block_duration_seconds'))}"
                                + (f" (durasi blokir {dur(e.get('configured_block_seconds'))})"
                                   if e.get('configured_block_seconds') else "")
                                + "."),
    "RECOVERY_COMPLETE": lambda e: ("✅ ESP32 pulih, status IDS kembali NORMAL.\n"
                                    "Blokir (jika ada) tetap berjalan selama penyerang masih mengirim."),
}


def handle_followup(ev):
    if not FOLLOWUPS:
        return
    name = ev.get("event_name")
    case_id = ev.get("case_id")
    if not case_id or name not in FOLLOWUP_TEXT:
        return
    case = load_case(case_id)
    if not case:
        return  # case tidak pernah dikirim (mis. sebelum controller hidup)
    sent = case.setdefault("followups", [])
    if name in sent:
        return  # satu pesan per jenis per case (BLOCK_EXTENDED tidak spam)
    sent.append(name)
    save_case(case)
    enqueue(name.lower(), case_id, FOLLOWUP_TEXT[name](ev), reply_to_case=case_id)


def events_follower_loop():
    """Ikuti events.jsonl (seperti tail -F) dengan offset yang disimpan."""
    state = read_json(OFFSET_FILE, {}) or {}
    offset = state.get("offset")
    inode = state.get("inode")
    while True:
        try:
            st = os.stat(EVENTS_FILE)
        except OSError:
            time.sleep(2)
            continue
        if offset is None or inode is None:
            offset = st.st_size  # start pertama: jangan kirim ulang riwayat lama
            inode = st.st_ino
        if inode != st.st_ino or st.st_size < offset:
            offset = 0           # file dirotasi / dibuat ulang
            inode = st.st_ino
        if st.st_size > offset:
            with open(EVENTS_FILE, "rb") as f:
                f.seek(offset)
                chunk = f.read(1024 * 1024)
            last_nl = chunk.rfind(b"\n")
            if last_nl >= 0:
                for raw in chunk[:last_nl].splitlines():
                    try:
                        ev = json.loads(raw.decode("utf-8", errors="replace"))
                    except ValueError:
                        continue
                    if ev.get("source") == "telegram_controller":
                        continue
                    try:
                        if ev.get("event_name") == "DOS_CONFIRMED":
                            handle_dos_confirmed(ev)
                        else:
                            handle_followup(ev)
                    except Exception as exc:
                        log(f"EVENT_HANDLER_ERROR {type(exc).__name__}: {exc}")
                offset += last_nl + 1
                atomic_write_json(OFFSET_FILE, {"offset": offset, "inode": st.st_ino})
        time.sleep(0.5)


# ─────────────────────────── callback IGNORE ────────────────────────────

def read_token(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def request_ids_ignore(src_ip, case_id):
    token = read_token(OPERATOR_TOKEN_FILE)
    header = "X-GARDA-Operator-Token"
    if not token:
        token = read_token(LEGACY_TOKEN_FILE)  # server lama
        header = "X-IDS-Test-Token"
    if not token:
        raise RuntimeError("operator token tidak ditemukan")
    payload = json.dumps({"src_ip": src_ip, "case_id": case_id}).encode("utf-8")
    request = urllib.request.Request(
        f"{IDS_URL}/ignore", data=payload,
        headers={"Content-Type": "application/json", header: token}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            result = json.loads(exc.read().decode("utf-8"))
        except Exception:
            result = {"ok": False, "error": f"HTTP {exc.code}"}
    if not result.get("ok"):
        raise RuntimeError(result.get("error", "IGNORE rejected"))
    return result


def acknowledge_callback(callback_id, text):
    try:
        telegram_api("answerCallbackQuery",
                     {"callback_query_id": callback_id, "text": text, "show_alert": True}, timeout=10)
    except Exception as exc:
        log(f"CALLBACK_ERROR {exc}")


def process_callback(update):
    callback = update.get("callback_query")
    if not callback:
        return
    sender_id = callback.get("from", {}).get("id")
    chat_id = callback.get("message", {}).get("chat", {}).get("id")
    if sender_id != CHAT_ID or chat_id != CHAT_ID:
        acknowledge_callback(callback["id"], "Unauthorized")
        return

    parts = callback.get("data", "").split(":")
    if len(parts) != 3 or parts[0] != "ids" or parts[1] not in ("block", "ignore"):
        return
    _, action, case_id = parts
    case = load_case(case_id)
    if not case:
        acknowledge_callback(callback["id"], "Case sudah tidak tersedia.")
        return
    if case.get("status") != "PENDING":
        acknowledge_callback(callback["id"], "Case sudah diproses.")
        return

    ip = case.get("src_ip", "unknown")
    if action == "block":
        case["status"] = "BLOCK_DISABLED"
        save_case(case)
        acknowledge_callback(callback["id"], "Pemblokiran Telegram dinonaktifkan.")
        event("BLOCK_DISABLED", case_id, src_ip=ip)
        return

    log(f"IGNORE_REQUEST case={case_id} ip={ip}")
    event("IGNORE_REQUEST", case_id, src_ip=ip)
    try:
        result = request_ids_ignore(ip, case_id)
    except Exception as exc:
        log(f"IGNORE_API_FAILED case={case_id} ip={ip} error={exc}")
        event("IGNORE_FAILED", case_id, src_ip=ip, detail=str(exc)[:300])
        acknowledge_callback(callback["id"], f"IGNORE gagal: {exc}")
        return

    case["status"] = "IGNORED"
    case["ignore_action"] = result.get("action")
    save_case(case)
    acknowledge_callback(callback["id"], "IGNORE berhasil. Auto-block dihentikan untuk siklus ini.")
    enqueue("edit", case_id,
            "🟡 AUTO-BLOCK DIABAIKAN OPERATOR\n\n"
            f"Case      : {case_id}\n"
            f"Source IP : {ip}\n"
            f"Action    : {result.get('action', 'IGNORED')}\n\n"
            "Auto-block ditahan sampai IDS kembali NORMAL.\n"
            "Jika IP sebelumnya diblokir, blokir telah dilepas.",
            edit_case=case_id)
    log(f"IGNORE_APPLIED case={case_id} ip={ip} action={result.get('action')}")
    event("IGNORE_APPLIED", case_id, src_ip=ip, ignore_action=result.get("action"))


def process_pending_cases():
    now = time.time()
    for case in list_cases():
        if case.get("status") != "PENDING" or not case.get("message_id"):
            continue
        started = case.get("sent_unix") or now
        if now - started < DECISION_TIMEOUT:
            continue
        case["status"] = "EXPIRED_NO_ACTION"
        case["expired_at"] = now
        save_case(case)
        log(f"EXPIRED_NO_ACTION case={case['case_id']} ip={case.get('src_ip', 'unknown')}")
        event("EXPIRED_NO_ACTION", case["case_id"], src_ip=case.get("src_ip"),
              decision="no operator callback before decision window expired",
              does_not_prove_firewall_state=True)
        # Hapus tombol IGNORE yang sudah kedaluwarsa.
        try:
            telegram_api("editMessageReplyMarkup", {
                "chat_id": CHAT_ID, "message_id": case["message_id"],
                "reply_markup": json.dumps({"inline_keyboard": []}),
            }, timeout=10)
        except Exception:
            pass


def cleanup_old_cases(max_age=7 * 86400):
    now = time.time()
    for case in list_cases():
        created = case.get("sent_unix") or case.get("expired_at")
        if created and now - float(created) > max_age:
            try:
                os.remove(case_path(case["case_id"]))
            except OSError:
                pass


def poller_loop():
    offset = 0
    while True:
        try:
            response = telegram_api("getUpdates", {
                "offset": offset + 1,
                "timeout": POLL_TIMEOUT,
                "allowed_updates": json.dumps(["callback_query"]),
            })
            if not response.get("ok"):
                raise RuntimeError(response.get("description", "getUpdates not ok"))
            with _state_lock:
                _health["last_poll_ok_unix"] = time.time()
            for update in response.get("result", []):
                offset = update["update_id"]
                try:
                    process_callback(update)
                except Exception as exc:
                    log(f"CALLBACK_HANDLER_ERROR {type(exc).__name__}: {exc}")
        except Exception as exc:
            with _state_lock:
                _health["last_error"] = f"poll: {type(exc).__name__}"
            log_error_limited("GET_UPDATES_ERROR", f"{type(exc).__name__}: {exc}")
            time.sleep(3)


def main():
    for d in (STATE_DIR, OUTBOX_DIR):
        os.makedirs(d, exist_ok=True)
    log("Telegram controller v2 started")
    event("TELEGRAM_CONTROLLER_STARTED", None)
    for target, name in ((sender_loop, "sender"), (events_follower_loop, "events"),
                         (poller_loop, "poller")):
        threading.Thread(target=target, name=name, daemon=True).start()
    last_cleanup = 0.0
    while True:
        write_heartbeat()
        try:
            process_pending_cases()
            if time.time() - last_cleanup > 3600:
                cleanup_old_cases()
                last_cleanup = time.time()
        except Exception as exc:
            log(f"MAIN_LOOP_ERROR {type(exc).__name__}: {exc}")
        time.sleep(5)


if __name__ == "__main__":
    main()
