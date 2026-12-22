#!/usr/bin/env python3
"""Uji format pesan Telegram controller (tanpa jaringan, tanpa bot asli).
usage: test_telegram_format.py <alerting/telegram_webhook.py> <xai_sample.json>"""
import importlib.util
import json
import os
import sys
import tempfile

tmp = tempfile.mkdtemp(prefix="garda_tg_test_")
env = os.path.join(tmp, "ids-telegram.env")
with open(env, "w", encoding="utf-8") as f:
    f.write("TELEGRAM_BOT_TOKEN=000:UJI\nTELEGRAM_CHAT_ID=1\nTELEGRAM_API_BASE=http://127.0.0.1:9\n")
os.environ["IDS_TELEGRAM_ENV"] = env
spec = importlib.util.spec_from_file_location("tg_test", sys.argv[1])
tg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tg)
sample = json.load(open(sys.argv[2], encoding="utf-8"))

ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)))
    ok = ok and bool(cond)


MITRE = {"ics": {"id": "T0814", "technique": "Denial of Service", "tactic": "Inhibit Response Function",
                 "tactic_id": "TA0107"},
         "enterprise": {"id": "T1499.002", "parent_id": "T1499", "technique": "x", "tactic": "Impact",
                        "tactic_id": "TA0040"}}
tele = {"attribution": "flow", "interval_ms": 700, "jitter_ms": 3, "packet_rate_pps": 69.6,
        "ips_counter": 3, "ips_threshold": 20}
case = {"case_id": "GARDA-20261221-000001", "detected_at": "2026-12-21T20:00:00+07:00",
        "device_id": "esp32", "src_ip": "10.200.0.2", "rtt_ms": 19, "rf_prediction": "dos",
        "xgb_prediction": "dos", "xai": sample["xai"], "mitre": MITRE}
text = tg.alert_text(case, tele)
print("----- contoh alert -----\n" + text + "\n------------------------")
check("alert memuat bagian XAI", "🧠 Alasan deteksi (XAI · SHAP, 10 sampel):" in text)
check("alert memuat baris packet rate", "1. packet rate 69.6 pps (normal ±1.7 · 41×) — 86%" in text)
check("alert memuat keyakinan model", "Keyakinan P(DoS): RF" in text)
check("alert memuat MITRE", "T0814 Denial of Service (ICS · Inhibit Response Function)" in text and "T1499.002" in text)
check("tombol/keputusan tetap ada", "Tekan IGNORE" in text)
check("panjang pesan < 4096", len(text) < 4096, len(text))

old_case = {k: v for k, v in case.items() if k not in ("xai", "mitre")}
old_text = tg.alert_text(old_case, tele)
check("event lama: tanpa bagian XAI/MITRE", "XAI" not in old_text and "MITRE" not in old_text)
check("xai rusak tidak error", tg.xai_lines({"features": {"rtt_ms": {"share": "x"}}}) == []
      and tg.xai_lines(None) == [] and tg.mitre_line("x") is None)

ab_new = tg.FOLLOWUP_TEXT["AUTO_BLOCK"]({
    "src_ip": "10.200.0.2", "target_ip": "192.168.1.76", "block_duration_seconds": 600,
    "ips_counter": 1, "offender_strike": 2, "next_block_seconds": 3600, "offender_window_hours": 24.0,
    "d3fend": {"id": "D3-ITF", "technique": "Inbound Traffic Filtering"}})
print("----- contoh AUTO_BLOCK -----\n" + ab_new + "\n-----------------------------")
check("AUTO_BLOCK: 10 menit, pelaku berulang ke-2", "diblokir 10 menit" in ab_new
      and "pelanggaran ke-2 dalam 24 jam" in ab_new and "Bila menyerang lagi: 1 jam" in ab_new)
check("AUTO_BLOCK: D3FEND", "D3-ITF Inbound Traffic Filtering" in ab_new)
ab_first = tg.FOLLOWUP_TEXT["AUTO_BLOCK"]({"src_ip": "10.200.0.2", "target_ip": "192.168.1.76",
                                           "block_duration_seconds": 60, "ips_counter": 20,
                                           "offender_strike": 1, "next_block_seconds": 600,
                                           "offender_window_hours": 24.0})
check("AUTO_BLOCK pertama: 60 detik, berikutnya 10 menit", "diblokir 60 detik" in ab_first
      and "Pelanggaran ke-1" in ab_first and "10 menit" in ab_first, ab_first)
ab_old = tg.FOLLOWUP_TEXT["AUTO_BLOCK"]({"src_ip": "10.200.0.2", "target_ip": "192.168.1.76",
                                         "block_duration_seconds": 60, "ips_counter": 20})
check("AUTO_BLOCK event lama tetap terbaca", "diblokir 60 detik" in ab_old and "Pelanggaran" not in ab_old, ab_old)
exp = tg.FOLLOWUP_TEXT["BLOCK_EXPIRED"]({"observed_block_duration_seconds": 612.4, "configured_block_seconds": 600})
check("BLOCK_EXPIRED dengan durasi", exp == "🔓 Blokir berakhir setelah 10 menit 12 detik (durasi blokir 10 menit).", exp)
exp_old = tg.FOLLOWUP_TEXT["BLOCK_EXPIRED"]({"observed_block_duration_seconds": 61.2})
check("BLOCK_EXPIRED event lama", exp_old == "🔓 Blokir berakhir setelah 61 detik.", exp_old)
ext = tg.FOLLOWUP_TEXT["BLOCK_EXTENDED"]({"dropped_pps": 80, "block_age_seconds": 30, "new_timeout_seconds": 600})
check("BLOCK_EXTENDED menyebut timeout baru", "timeout baru 10 menit" in ext, ext)
check("dur()", [tg.dur(x) for x in (60, 90, 600, 3600, 3660, None)]
      == ["60 detik", "90 detik", "10 menit", "1 jam", "1 jam 1 menit", "-"])

print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
sys.exit(0 if ok else 1)
