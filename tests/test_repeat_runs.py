#!/usr/bin/env python3
"""Uji garda-repeat-runs dengan Pi tiruan (tanpa serangan, tanpa jaringan).

  python3 tests/test_repeat_runs.py deploy/scripts/garda-repeat-runs

Pi tiruan mensimulasikan: status IDS, label, blokir + perpanjangan, memori
pelaku (strike), retransmisi TCP setelah serangan (umur blokir 79/159 dtk),
sisa koneksi di namespace, garda-reset-ips (bisa ditolak), dan dos_attack.py
(event LABEL_CHANGED, DOS_CONFIRMED, AUTO_BLOCK, ringkasan runs/<id>.json).
"""
import csv
import importlib.machinery
import importlib.util
import json
import os
import signal
import sys
import tempfile
from datetime import datetime, timedelta, timezone

SCRIPT = sys.argv[1] if len(sys.argv) > 1 else "deploy/scripts/garda-repeat-runs"
TMP = tempfile.mkdtemp(prefix="garda_repeat_test_")
os.environ["GARDA_LOG_DIR"] = os.path.join(TMP, "log")
os.environ["GARDA_LIVE_DIR"] = os.path.join(TMP, "live")
os.environ["GARDA_ENV_FILE"] = os.path.join(TMP, "none.env")
os.makedirs(os.environ["GARDA_LOG_DIR"])
os.makedirs(os.path.join(os.environ["GARDA_LIVE_DIR"], "runs"))

loader = importlib.machinery.SourceFileLoader("garda_repeat_runs", SCRIPT)
spec = importlib.util.spec_from_loader("garda_repeat_runs", loader)
R = importlib.util.module_from_spec(spec)
loader.exec_module(R)

TZ = timezone(timedelta(hours=7))
T0 = datetime(2026, 12, 23, 9, 0, tzinfo=TZ).timestamp()
LADDER = [60, 600, 3600]
FAILS = []


def check(name, cond, info=""):
    print(("  [OK]   " if cond else "  [GAGAL] ") + name + (f"  ({info})" if info and not cond else ""))
    if not cond:
        FAILS.append(name)


# ---------------------------------------------------------------------------
# Pi tiruan
# ---------------------------------------------------------------------------

class FakeProc:
    def __init__(self, sim, run, rc=0):
        self.sim, self.run, self.rc = sim, run, rc
        self.signals, self.terminated = [], False
        self.emitted = 0

    def send_signal(self, sig):
        self.signals.append((self.sim.t, sig))
        if sig == signal.SIGINT:
            self.sim.stop_run(self.run, self.sim.t + 1.0)

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return self.rc


class Sim:
    def __init__(self, **kw):
        self.t = T0
        self.events, self.tel, self.meta = [], [], {}
        self.label, self.run_id = "normal", None
        self.strikes = kw.get("strikes", 0)
        self.memory_until = kw.get("memory_until", 0.0)
        self.blocks = []                       # dict start, end
        self.runs = []
        self.pending = []                      # (t, fn)
        self.tel_t = T0 - 400
        self.ids_bad_until = kw.get("ids_bad_until", 0.0)      # kasus aktif (RECOVERY MONITORING)
        self.noise = kw.get("noise", True)                      # noise ML seperti data nyata
        self.sockets_until = kw.get("sockets_until", 0.0)
        self.extra_flow = kw.get("extra_flow", [])   # (t0, t1, pps, reaches_esp32)
        self.reset_refusals = kw.get("reset_refusals", 0)
        self.reset_keeps_strike = kw.get("reset_keeps_strike", False)
        self.attack_rc = kw.get("attack_rc", 0)
        self.bad_runs = kw.get("bad_runs", set())      # run ke-n diblokir lewat memori pelaku (tidak sah)
        self.kbint_attack_at = kw.get("kbint_attack_at")     # detik sejak serangan mulai
        self.kbint_sleep_at = kw.get("kbint_sleep_at")       # waktu absolut
        self.kbint_done = False
        self.calls = []
        self.procs = []
        self.log = []
        for e in kw.get("prior_events", []):
            self.events.append(e)
        for b in kw.get("prior_blocks", []):
            self.blocks.append(dict(b))
        self.prior_label_end = kw.get("prior_label_end")
        if self.prior_label_end:
            self.emit("LABEL_CHANGED", self.prior_label_end, label="normal", run_id="MANUAL")

    # -- waktu ---------------------------------------------------------------
    def advance(self, dt):
        end = self.t + dt
        while True:
            self.pending.sort(key=lambda x: x[0])
            if self.pending and self.pending[0][0] <= end:
                tp, fn = self.pending.pop(0)
                self.gen_tel(tp)
                self.t = max(self.t, tp)
                fn()
            else:
                break
        self.gen_tel(end)
        self.t = end

    def emit(self, name, t, **f):
        e = {"event_name": name, "timestamp_unix": round(t, 3),
             "timestamp": datetime.fromtimestamp(t, TZ).isoformat()}
        e.update(f)
        self.events.append(e)
        self.events.sort(key=lambda x: x["timestamp_unix"])

    # -- keadaan -------------------------------------------------------------
    def blocked(self, t):
        return any(b["start"] <= t < b["end"] for b in self.blocks)

    def state(self, t):
        attack = next((r for r in self.runs if r["start"] + 0.3 <= t < r["end"]), None)
        blocked = self.blocked(t)
        flow, esp = 0.0, 0.0
        if attack:
            flow = 80.0
        for r in self.runs:
            ab = r.get("ab_t")
            if ab and t >= r["end"]:
                for age in (79.0, 159.0):
                    if ab + age <= t < ab + age + 2.0:
                        flow = max(flow, 6.0)
        for (a, b, pps, reach) in self.extra_flow:
            if a <= t < b:
                flow = max(flow, pps)
        dropped = flow if blocked else 0.0
        st, k = "NORMAL", 0
        if attack and 0.5 <= t - attack["start"] < 22.0:
            st, k = "DOS ATTACK IN PROGRESS", 10
        elif t < self.ids_bad_until:
            st, k = "RECOVERY MONITORING", 0
        elif self.noise:
            i = int(round(t * 2))                  # sampel 0,5 dtk; ~19 % sampel K>0 tanpa serangan
            if i % 7 == 0:
                st, k = "UNDER MONITORING", 1
            elif i % 21 == 1:
                st, k = "UNDER MONITORING", 2
        ml = "dos" if attack and not blocked and t - attack["start"] >= 0.4 else "normal"
        return {"final_state": st, "attack_counter": k, "block_active": blocked, "flow_pps": flow,
                "dropped_pps": dropped, "rf_prediction": ml, "xgb_prediction": ml,
                "ips_threshold": 20}

    def gen_tel(self, upto):
        while self.tel_t + 0.5 <= upto:
            self.tel_t += 0.5
            row = self.state(self.tel_t)
            row.update(timestamp_unix=round(self.tel_t, 3), label=self.label_at(self.tel_t))
            self.tel.append(row)

    def label_at(self, t):
        lab = "normal"
        for e in self.events:
            if e["event_name"] == "LABEL_CHANGED" and e["timestamp_unix"] <= t:
                lab = e["label"]
        return lab

    def sockets(self, t):
        n = 1 if t < self.sockets_until else 0
        for r in self.runs:
            if r.get("ab_t") and r["end"] <= t < r["ab_t"] + 165.0:
                n += 3
        return n

    # -- serangan ------------------------------------------------------------
    def start_run(self):
        n = len(self.runs) + 1
        s = self.t + 1.0
        run = {"run_id": f"RUN{n:02d}", "start": s, "end": s + 80.0, "stopped": False}
        self.runs.append(run)
        self.pending.append((s, lambda: self._label(run, "dos")))
        self.pending.append((s + 6.0, lambda: self._confirm(run)))
        self.pending.append((s + 17.0, lambda: self._autoblock(run)))
        run["end_fn"] = lambda: self._finish(run)
        self.pending.append((run["end"], run["end_fn"]))
        return run

    def _label(self, run, lab):
        self.label = lab
        self.emit("LABEL_CHANGED", self.t, label=lab, run_id=run["run_id"])

    def _confirm(self, run):
        if self.t < run["end"]:
            self.emit("DOS_CONFIRMED", self.t, case_id=run["run_id"])

    def _autoblock(self, run):
        if self.t >= run["end"]:
            return
        memory = self.t < self.memory_until or len(self.runs) in self.bad_runs
        strike = self.strikes + 1 + (1 if len(self.runs) in self.bad_runs else 0)
        block = LADDER[min(strike - 1, 2)]
        self.strikes = strike
        run["ab_t"] = self.t
        b = {"start": self.t, "end": max(self.t + block, run["end"] - 1.0 + block)}
        run["block"] = b
        self.blocks.append(b)
        self.memory_until = b["end"] + 300.0
        self.emit("AUTO_BLOCK", self.t, case_id=run["run_id"], offender_strike=strike,
                  block_duration_seconds=block, ips_counter=1 if memory else 20, ips_threshold=20)

    def _finish(self, run):
        if run.get("finished"):
            return
        run["finished"] = True
        self._label(run, "normal")
        self.label = "normal"
        self.meta[run["run_id"]] = {"run_id": run["run_id"], "duration_seconds": round(run["end"] - run["start"], 2),
                                    "labelled": True}
        if run.get("block") and run["block"]["end"] > run["end"] - 1.0 + 60 and run["block"]["end"] - run["block"]["start"] <= 60 + 80:
            pass

    def stop_run(self, run, t_end):
        if run.get("finished") or t_end >= run["end"]:
            return
        self.pending = [(t, fn) for (t, fn) in self.pending if fn is not run["end_fn"]]
        run["end"] = t_end
        if run.get("block"):
            run["block"]["end"] = max(run["ab_t"] + 60, t_end - 1.0 + 60)
        self.pending.append((t_end, run["end_fn"]))


class FakeEnv:
    def __init__(self, sim):
        self.sim = sim

    def now(self):
        return self.sim.t

    def sleep(self, s):
        self.sim.advance(s)
        k = self.sim.kbint_sleep_at
        if k is not None and not self.sim.kbint_done and self.sim.t >= k:
            self.sim.kbint_done = True
            raise KeyboardInterrupt

    def say(self, msg):
        self.sim.log.append((round(self.sim.t - T0, 1), msg))

    def write_raw(self, text):
        pass

    def status(self):
        st = self.sim.state(self.sim.t)
        k = self.sim.strikes
        names = {"NORMAL": "NORMAL", "UNDER MONITORING": "UNDER_MONITORING", "DOS ATTACK IN PROGRESS": "DOS_ATTACK",
                 "RECOVERY MONITORING": "RECOVERY_MONITORING"}
        return {"ids_state": names[st["final_state"]], "attack_counter": st["attack_counter"],
                "current_label": self.sim.label, "ips_ignore_active": False,
                "ips_block": {"offender_strike": k, "next_block_seconds": LADDER[min(k, 2)],
                              "block_ladder": "60,600,3600"},
                "ips_extend_rule": {"consecutive_samples": 2}}

    def last_telemetry(self):
        self.sim.gen_tel(self.sim.t)
        return dict(self.sim.tel[-1]) if self.sim.tel else None

    def nft_blocked(self):
        return self.sim.blocked(self.sim.t)

    def leftover_sockets(self):
        return self.sim.sockets(self.sim.t)

    def offsets(self):
        self.sim.gen_tel(self.sim.t)
        return {"events": len(self.sim.events), "tel": len(self.sim.tel)}

    def events_since(self, off):
        # Event bisa disisipkan berurutan; ambil berdasarkan waktu mulai offset.
        return list(self.sim.events)

    def telemetry_since(self, off):
        self.sim.gen_tel(self.sim.t)
        return self.sim.tel[off["tel"]:]

    def tail_telemetry(self, tel_off):
        self.sim.gen_tel(self.sim.t)
        return self.sim.tel[tel_off:], len(self.sim.tel)

    def last_attack_end(self):
        ts = [e["timestamp_unix"] for e in self.sim.events if e["event_name"] == "LABEL_CHANGED"]
        return max(ts) if ts else None

    def run_meta(self, run_id):
        return self.sim.meta.get(run_id)

    def run_reset(self, reason):
        sim = self.sim
        sim.calls.append(("reset", sim.t))
        st = sim.state(sim.t)
        if st["final_state"] != "NORMAL":
            return 1, "Reset ditolak (HTTP 409): attack cycle active; use IGNORE"
        if sim.reset_refusals > 0:
            sim.reset_refusals -= 1
            return 1, "Reset ditolak (HTTP 409): attacker still sending while blocked"
        was_blocked = sim.blocked(sim.t)
        for b in sim.blocks:
            if b["start"] <= sim.t < b["end"]:
                b["end"] = sim.t
        removed = sim.strikes
        if not sim.reset_keeps_strike:
            sim.strikes = 0
        sim.memory_until = 0.0
        sim.emit("OFFENDER_RESET", sim.t, reason=reason, removed_strikes=removed)
        if was_blocked:
            sim.emit("UNBLOCK_APPLIED", sim.t, reason="operator_reset")
        return 0, "Reset berhasil:"

    def spawn_attack(self, extra):
        sim = self.sim
        sim.calls.append(("attack", sim.t, list(extra)))
        run = sim.start_run()
        p = FakeProc(sim, run, rc=sim.attack_rc)
        p.lines_sent = False
        sim.procs.append(p)
        return p

    def read_output(self, proc, timeout):
        sim = self.sim
        sim.advance(timeout)
        run = proc.run
        k = sim.kbint_attack_at
        if k is not None and not sim.kbint_done and sim.t >= run["start"] + k:
            sim.kbint_done = True
            raise KeyboardInterrupt
        out = []
        if not proc.lines_sent:
            proc.lines_sent = True
            out += [" DoS Attacker v9.0\n", f" Run ID       : {run['run_id']}\n"]
        if run.get("finished") and sim.t >= run["end"] + 0.5:
            return out or None
        return out


def make_args(**kw):
    argv = ["--yes", "--poll", "2"]
    for k, v in kw.items():
        argv += [f"--{k.replace('_', '-')}", str(v)]
    return argv


def run_batch(sim, out_name, **kw):
    out = os.path.join(TMP, out_name)
    rc = R.main(make_args(out_dir=out, **kw), env=FakeEnv(sim))
    rows = []
    p = os.path.join(out, "summary.csv")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
    return rc, rows, out


def attacks(sim):
    return [c for c in sim.calls if c[0] == "attack"]


# ---------------------------------------------------------------------------
# 1. Jalur normal: 3 run, semuanya sah
# ---------------------------------------------------------------------------
print("1. Tiga run bersih berturut-turut")
sim = Sim()
rc, rows, out = run_batch(sim, "b1", runs=3)
check("selesai tanpa berhenti (rc 0)", rc == 0, rc)
check("3 baris ringkasan", len(rows) == 3, len(rows))
check("semua run sah", all(r["sah"] == "ya" for r in rows), [r["alasan"] for r in rows])
check("run_id tercatat", [r["run_id"] for r in rows] == ["RUN01", "RUN02", "RUN03"], [r["run_id"] for r in rows])
check("semua blokir pertama 60 dtk lewat jalur ambang",
      all(r["pelanggaran_ke"] == "1" and r["blokir_s"] == "60" and r["jalur_blokir"] == "ambang" for r in rows))
resets = [c[1] for c in sim.calls if c[0] == "reset"]
starts = [r["start"] for r in sim.runs]
check("reset dijalankan sebelum tiap serangan", len(resets) == 3 and all(resets[i] < starts[i] for i in range(3)))
check("tidak pernah memotong blokir yang masih aktif (tanpa UNBLOCK_APPLIED)",
      not any(e["event_name"] == "UNBLOCK_APPLIED" for e in sim.events))
gaps = [starts[i] - sim.runs[i - 1]["end"] for i in range(1, 3)]
check("jeda antar run >= 120 dtk", all(g >= 120 for g in gaps), gaps)
retx = [r["ab_t"] + 159.0 + 2.0 for r in sim.runs[:-1]]
check("run berikutnya menunggu retransmisi terakhir + 60 dtk tenang",
      all(starts[i + 1] - retx[i] >= 60 for i in range(2)), [starts[i + 1] - retx[i] for i in range(2)])
check("tenang sebelum run >= 60 dtk", all(float(r["tenang_sebelum_s"]) >= 60 for r in rows),
      [r["tenang_sebelum_s"] for r in rows])
check("dos_attack.py tanpa argumen tambahan", all(c[2] == [] for c in attacks(sim)))
check("serangan diluncurkan saat IDS NORMAL dan K=0 (dengan noise)",
      all(sim.state(c[1])["final_state"] == "NORMAL" and sim.state(c[1])["attack_counter"] == 0 for c in attacks(sim)))
noise_share = sum(1 for r in sim.tel if r["final_state"] == "UNDER MONITORING") / len(sim.tel)
check("simulasi memuat noise K>0 seperti data nyata (>= 15 % sampel)", noise_share >= 0.15, noise_share)
check("log per run ada", all(os.path.exists(os.path.join(out, f"run{i:02d}.log")) for i in (1, 2, 3)))

# ---------------------------------------------------------------------------
# 2. Reset ditolak dua kali lalu berhasil
# ---------------------------------------------------------------------------
print("2. Reset ditolak 2x lalu berhasil")
sim = Sim(reset_refusals=2)
rc, rows, _ = run_batch(sim, "b2", runs=1)
check("run tetap jalan dan sah", rc == 0 and len(rows) == 1 and rows[0]["sah"] == "ya", rows)
check("tercatat 3 percobaan reset", rows and rows[0]["reset_percobaan"] == "3", rows)
check("reset tidak pernah dicoba saat IDS tidak NORMAL",
      all(sim.state(t)["final_state"] == "NORMAL" for (c, t) in [x[:2] for x in sim.calls] if c == "reset"))

# ---------------------------------------------------------------------------
# 3. Reset selalu ditolak -> tidak menyerang
# ---------------------------------------------------------------------------
print("3. Reset selalu ditolak")
sim = Sim(reset_refusals=99)
rc, rows, _ = run_batch(sim, "b3", runs=2, reset_tries=4, reset_delay=5)
check("tidak ada serangan", not attacks(sim))
check("batch berhenti (rc 1)", rc == 1)
check("alasan reset gagal tercatat", rows and "garda-reset-ips gagal 4x" in rows[0]["alasan"], rows)

# ---------------------------------------------------------------------------
# 4. Reset tidak menghapus riwayat -> blokir berikutnya 600 dtk -> tidak menyerang
# ---------------------------------------------------------------------------
print("4. Blokir berikutnya bukan 60 dtk")
sim = Sim(strikes=1, reset_keeps_strike=True)
rc, rows, _ = run_batch(sim, "b4", runs=2)
check("tidak ada serangan", not attacks(sim))
check("alasan menyebut 600 dtk", rows and "blokir berikutnya 600" in rows[0]["alasan"], rows)

# ---------------------------------------------------------------------------
# 5. Mulai tepat setelah serangan manual: blokir aktif, sisa koneksi, IDS belum normal
# ---------------------------------------------------------------------------
print("5. Mulai saat sisa run manual belum habis")
sim = Sim(strikes=1, prior_label_end=T0 - 10, prior_blocks=[{"start": T0 - 60, "end": T0 + 50}],
          sockets_until=T0 + 140, ids_bad_until=T0 + 30, extra_flow=[(T0 + 90, T0 + 92, 6.0, True)])
rc, rows, _ = run_batch(sim, "b5", runs=1)
s1 = sim.runs[0]["start"] if sim.runs else None
check("run sah", rows and rows[0]["sah"] == "ya", rows)
check("menunggu jeda 120 dtk sejak serangan manual", s1 and s1 - (T0 - 10) >= 120, s1 and s1 - T0)
check("menunggu sisa koneksi habis + tenang 60 dtk", s1 and s1 >= T0 + 140 + 60, s1 and s1 - T0)
check("menunggu lonjakan +90 dtk lewat + tenang 60 dtk", s1 and s1 >= T0 + 92 + 60)
check("blokir lama tidak dipotong reset", not any(e["event_name"] == "UNBLOCK_APPLIED" for e in sim.events))

# ---------------------------------------------------------------------------
# 6. Tidak pernah tenang -> batal tanpa serangan
# ---------------------------------------------------------------------------
print("6. Kondisi tidak pernah tenang")
sim = Sim(ids_bad_until=T0 + 10_000)
rc, rows, _ = run_batch(sim, "b6", runs=2, max_wait=300)
check("tidak ada serangan dan tidak ada reset", not attacks(sim) and not sim.calls)
check("alasan tidak tenang", rc == 1 and rows and "tidak tenang" in rows[0]["alasan"], rows)

# ---------------------------------------------------------------------------
# 7. Ctrl+C saat serangan
# ---------------------------------------------------------------------------
print("7. Ctrl+C di tengah serangan")
sim = Sim(kbint_attack_at=30)
rc, rows, _ = run_batch(sim, "b7", runs=3)
p = sim.procs[0] if sim.procs else None
check("hanya 1 serangan, tidak lanjut ke run 2", len(attacks(sim)) == 1)
check("SIGINT diteruskan ke dos_attack.py", p and any(sig == signal.SIGINT for _, sig in p.signals))
check("dos_attack.py tidak dipaksa mati", p and not p.terminated)
check("label kembali normal", sim.label == "normal")
check("run dicatat dihentikan, tidak sah", rows and rows[0]["sah"] == "tidak" and "dihentikan" in rows[0]["alasan"], rows)
check("rc 1", rc == 1)

# ---------------------------------------------------------------------------
# 8. Ctrl+C saat menunggu
# ---------------------------------------------------------------------------
print("8. Ctrl+C saat menunggu tenang")
sim = Sim(kbint_sleep_at=T0 + 20)
rc, rows, out = run_batch(sim, "b8", runs=3)
check("tidak ada serangan", not attacks(sim))
check("ringkasan ada (header saja), rc 1", rc == 1 and rows == [] and os.path.exists(os.path.join(out, "summary.csv")))

# ---------------------------------------------------------------------------
# 9. dos_attack.py gagal (misalnya registrasi ditolak)
# ---------------------------------------------------------------------------
print("9. dos_attack.py gagal")
sim = Sim(attack_rc=1)
rc, rows, _ = run_batch(sim, "b9", runs=3)
check("berhenti setelah 1 percobaan", len(attacks(sim)) == 1 and rc == 1)
check("dicatat gagal", rows and rows[0]["sah"] == "tidak" and "gagal" in rows[0]["alasan"], rows)

# ---------------------------------------------------------------------------
# 10. Folder hasil tidak pernah ditimpa
# ---------------------------------------------------------------------------
print("10. Folder hasil sudah ada")
try:
    run_batch(Sim(), "b1", runs=1)
    check("menolak folder yang sudah ada", False)
except SystemExit:
    check("menolak folder yang sudah ada", True)

# ---------------------------------------------------------------------------
# 11. Argumen tambahan diteruskan, durasi diharapkan ikut
# ---------------------------------------------------------------------------
print("11. Argumen tambahan untuk dos_attack.py")
sim = Sim()
out = os.path.join(TMP, "b11")
rc = R.main(["--yes", "--poll", "2", "--runs", "1", "--out-dir", out, "--", "--threads", "15"], env=FakeEnv(sim))
check("argumen diteruskan", attacks(sim) and attacks(sim)[0][2] == ["--threads", "15"])

print("11b. --sah: ulangi sampai N run sah")
sim = Sim(bad_runs={1})
rc, rows, _ = run_batch(sim, "b11b", runs=5, sah=2)
check("run 1 tidak sah, berhenti setelah 2 run sah (3 run)", rc == 0 and [r["sah"] for r in rows] == ["tidak", "ya", "ya"],
      [(r["sah"], r["alasan"]) for r in rows])
check("run 2 menunggu blokir 600 dtk run 1 habis (tanpa memotongnya)",
      not any(e["event_name"] == "UNBLOCK_APPLIED" for e in sim.events) and sim.runs[1]["start"] >= sim.runs[0]["block"]["end"] + 60)
sim = Sim(bad_runs={1, 2})
rc, rows, _ = run_batch(sim, "b11c", runs=3, sah=2)
check("target tidak tercapai -> rc 1", rc == 1 and len(rows) == 3, (rc, len(rows)))

# ---------------------------------------------------------------------------
# 12. Aturan sah/tidak sah (judge_run) pada pola nyata 22-12-2026
# ---------------------------------------------------------------------------
print("12. Penilaian run (pola dari data 22-12-2026)")
S = T0 + 1000.0


def tel_rows(t0, t1, **over):
    rows, t = [], t0
    while t < t1:
        r = {"timestamp_unix": t, "final_state": "NORMAL", "attack_counter": 0, "block_active": False,
             "flow_pps": 0.0, "dropped_pps": 0.0, "rf_prediction": "normal", "xgb_prediction": "normal",
             "ips_threshold": 20}
        for k, v in over.items():
            r[k] = v(t) if callable(v) else v
        rows.append(r)
        t += 0.5
    return rows


def base_events(strike=1, block=60, ipc=20, extra=()):
    ev = [{"event_name": "LABEL_CHANGED", "timestamp_unix": S, "label": "dos", "run_id": "X"},
          {"event_name": "DOS_CONFIRMED", "timestamp_unix": S + 6.0},
          {"event_name": "AUTO_BLOCK", "timestamp_unix": S + 17.0, "offender_strike": strike,
           "block_duration_seconds": block, "ips_counter": ipc},
          {"event_name": "LABEL_CHANGED", "timestamp_unix": S + 80.9, "label": "normal", "run_id": "X"}]
    return ev + list(extra)


META = {"duration_seconds": 80.9, "labelled": True}
during = tel_rows(S, S + 81, flow_pps=80.0, rf_prediction=lambda t: "dos" if t >= S + 0.4 else "normal",
                  xgb_prediction=lambda t: "dos" if t >= S + 0.4 else "normal")
clean_pre = tel_rows(S - 300, S)

res = R.judge_run("X", base_events(), clean_pre + during, META)
check("run bersih -> sah", res["valid"], res["reasons"])
check("metrik waktu terisi", res["confirmed_s"] == 6.0 and res["auto_block_s"] == 17.0 and res["first_ml_s"] == 0.5,
      res)

# Pola 20261222-105737-20ae66: blokir lama dilepas reset 4 dtk sebelum mulai, paket terakhir
# run sebelumnya dibuang di Pi (tidak sampai ESP32) 9,5 dtk sebelum mulai.
pre_105737 = (tel_rows(S - 300, S - 9.5, block_active=True, flow_pps=lambda t: 15.0 if t > S - 12 else 14.8,
                       dropped_pps=lambda t: 15.0 if t > S - 12 else 14.8)
              + tel_rows(S - 9.5, S - 4.0, block_active=True) + tel_rows(S - 4.0, S))
res = R.judge_run("X", base_events(), pre_105737 + during, META)
check("pola 105737 (trafik terakhir dibuang di Pi, ESP32 bersih) -> sah", res["valid"], res["reasons"])
check("tenang sebelum run ~10 dtk dihitung", 9.5 <= res["quiet_before_s"] <= 10.0 and res["esp32_quiet_before_s"] >= 300 - 1,
      (res["quiet_before_s"], res["esp32_quiet_before_s"]))

res = R.judge_run("X", base_events(strike=2, block=600, ipc=1), clean_pre + during, META)
check("pola 100454/104314 (blokir ke-2, memori pelaku) -> tidak sah",
      not res["valid"] and any("memori pelaku" in r for r in res["reasons"])
      and any("blokir ke-2" in r for r in res["reasons"]), res["reasons"])

pre_k = clean_pre[:-1] + [dict(clean_pre[-1], final_state="UNDER MONITORING", attack_counter=1)]
res = R.judge_run("X", base_events(), pre_k + during, META)
check("K=1 karena noise lalu kembali 0 sebelum konfirmasi -> sah", res["valid"] and res["k_at_start"] == 1, res["reasons"])
during_k = tel_rows(S, S + 81, flow_pps=80.0, attack_counter=lambda t: 1 + int((t - S) * 2))
res = R.judge_run("X", base_events(), pre_k + during_k, META)
check("K=1 saat mulai dan tidak kembali 0 (curi start) -> tidak sah",
      not res["valid"] and any("curi start" in r for r in res["reasons"]), res["reasons"])
pre_rec = clean_pre[:-1] + [dict(clean_pre[-1], final_state="RECOVERY MONITORING")]
res = R.judge_run("X", base_events(), pre_rec + during, META)
check("kasus sebelumnya masih RECOVERY MONITORING -> tidak sah",
      not res["valid"] and any("masih aktif" in r for r in res["reasons"]), res["reasons"])

blocked_pre = tel_rows(S - 300, S, block_active=True)
blocked_during = tel_rows(S, S + 81, block_active=True, flow_pps=80.0, dropped_pps=80.0)
ev_blocked = [e for e in base_events() if e["event_name"] == "LABEL_CHANGED"]
res = R.judge_run("X", ev_blocked, blocked_pre + blocked_during, META)
check("pola 104724/105200/105431 (mulai saat masih diblokir) -> tidak sah",
      not res["valid"] and any("masih diblokir" in r for r in res["reasons"])
      and any("DOS_CONFIRMED" in r for r in res["reasons"]), res["reasons"])

res = R.judge_run("X", base_events()[:1] + [{"event_name": "LABEL_CHANGED", "timestamp_unix": S + 15.2,
                                              "label": "normal"}],
                  clean_pre + during[:30], {"duration_seconds": 15.24, "labelled": True})
check("pola 105710 (dihentikan 15 dtk) -> tidak sah", not res["valid"] and any("15.2 dtk" in r for r in res["reasons"]),
      res["reasons"])

pre_esp = tel_rows(S - 300, S - 3, flow_pps=lambda t: 6.0 if t > S - 4 else 0.0) + tel_rows(S - 3, S)
res = R.judge_run("X", base_events(), pre_esp + during, META)
check("trafik penguji sampai ESP32 3 dtk sebelum mulai -> tidak sah",
      not res["valid"] and any("sampai ke ESP32" in r for r in res["reasons"]), res["reasons"])

res = R.judge_run("X", base_events(extra=[{"event_name": "IGNORE_APPLIED", "timestamp_unix": S + 30}]),
                  clean_pre + during, META)
check("IGNORE selama run -> tidak sah", not res["valid"] and any("IGNORE_APPLIED" in r for r in res["reasons"]))

res = R.judge_run("X", base_events()[:3], clean_pre + during, None)
check("label normal / ringkasan belum ada -> tidak sah",
      not res["valid"] and any("belum tercatat" in r for r in res["reasons"]))

# ---------------------------------------------------------------------------
# 13. --audit memberi hasil yang sama dengan batch (data tiruan ditulis ke file)
# ---------------------------------------------------------------------------
print("13. --audit membaca log dan menilai sama dengan batch")
sim = Sim(strikes=1, prior_label_end=T0 - 10, prior_blocks=[{"start": T0 - 60, "end": T0 + 50}])
rc, rows_b, _ = run_batch(sim, "b13", runs=2)
sim.advance(400)
with open(os.path.join(os.environ["GARDA_LOG_DIR"], "events.jsonl"), "w", encoding="utf-8") as f:
    for e in sim.events:
        f.write(json.dumps(e) + "\n")
with open(os.path.join(os.environ["GARDA_LOG_DIR"], "telemetry.jsonl"), "w", encoding="utf-8") as f:
    for r in sim.tel:
        f.write(json.dumps(r) + "\n")
for rid, m in sim.meta.items():
    with open(os.path.join(os.environ["GARDA_LIVE_DIR"], "runs", f"{rid}.json"), "w", encoding="utf-8") as f:
        json.dump(m, f)
audit_csv = os.path.join(TMP, "audit.csv")
R.main(["--audit", "--date", "2026-12-23", "--out", audit_csv])
with open(audit_csv, encoding="utf-8") as f:
    rows_a = list(csv.DictReader(f))
check("audit menemukan 2 run", [r["run_id"] for r in rows_a] == ["RUN01", "RUN02"], [r["run_id"] for r in rows_a])
same = all(a[k] == b[k] for a, b in zip(rows_a, rows_b)
           for k in ("run_id", "sah", "terkonfirmasi_s", "auto_block_s", "pelanggaran_ke", "blokir_s", "jalur_blokir"))
check("hasil audit = hasil batch", same, (rows_a, rows_b))

# ---------------------------------------------------------------------------
# 14. Skrip tidak mengubah layanan / firewall
# ---------------------------------------------------------------------------
print("14. Tidak ada perintah yang mengubah layanan atau firewall")
src = open(SCRIPT, encoding="utf-8").read()
for bad in ("systemctl", '"add"', '"delete"', '"flush"', "/setlabel", "garda.env\", \"w"):
    check(f"tidak memuat {bad}", bad not in src)

print()
if FAILS:
    print(f"GAGAL: {len(FAILS)} cek: {FAILS}")
    sys.exit(1)
print("SEMUA LULUS")
