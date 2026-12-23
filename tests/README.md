# Uji fitur 1-3 (XAI, blokir bertingkat, MITRE)

Jalankan dari root repo dengan Python venv server (scikit-learn 1.8.0, XGBoost 3.2.0).
Uji tidak menyentuh data riset: semua jalur tulis diarahkan ke folder sementara
dan nftables diganti tiruan.

```bash
PY=~/ids_server/venv/bin/python        # di Raspberry Pi
$PY tests/test_xai.py edge-server ~/ids_server            # TreeSHAP vs referensi (+ vs shap bila terpasang)
$PY tests/test_offenders.py edge-server                   # tangga blokir & ledger pelaku
$PY tests/test_ips_ladder.py edge-server/server.py edge-server
$PY tests/test_gate.py edge-server/server.py              # gerbang bukti trafik + XAI saat ditahan
$PY tests/test_obs.py edge-server                         # observability (Linux, butuh fcntl)
$PY tests/test_telegram_format.py alerting/telegram_webhook.py tests/xai_sample.json
$PY tests/test_server_e2e.py edge-server ~/ids_server     # server.py utuh di sandbox (Flask test client)
$PY tests/test_telemetry_v2.py edge-server ~/ids_server   # dataset v2: HMAC, anti-replay, kolom gerbang, CSV v2
$PY tests/test_server_http.py edge-server ~/ids_server      # proses server sungguhan di port 5055 (sandbox), termasuk kill -9
$PY tests/test_watchdog_extend.py edge-server/server.py   # aturan perpanjangan blokir 2 sampel berturut-turut
python3 tests/test_phase_split.py analysis                  # pemisah fase dataset (data buatan)
python3 tests/test_repeat_runs.py deploy/scripts/garda-repeat-runs   # pengulangan run dengan Pi tiruan
python3 tests/test_repeat_runs_attack.py deploy/scripts/garda-repeat-runs  # --attack + mode dataset --no-block
python3 tests/test_batch_audit.py analysis                  # audit batch (data buatan)
$PY tests/test_attack_common.py edge-server                 # penjaga sasaran lab + klien IDS (sesi tiruan)
$PY tests/test_syn_flood.py edge-server                     # paket/checksum SYN, pacer, worker (pengirim tiruan)
$PY tests/test_slowloris.py edge-server                     # permintaan sepotong + koneksi (socket tiruan)
$PY tests/test_reports.py edge-server                      # layanan Laporan & Log (data buatan, butuh flask)
```

`tests/samples/` berisi event hasil `test_server_e2e.py` (sandbox, bukan data riset);
dipakai untuk `wazuh-logtest` dan uji tampilan dashboard (`render_v3.py` dengan
`GARDA_INJECT_XAI` + `GARDA_INJECT_SAMPLES`).
