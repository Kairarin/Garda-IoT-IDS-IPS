#!/usr/bin/env python3
"""Uji penjelasan alert (garda_xai.py) memakai model ASLI GARDA.
usage: test_xai.py <folder edge-server> [folder model] [simpan contoh JSON]
  - membandingkan SHAP RF dengan algoritma referensi rekursif (Lundberg 2018,
    Alg. 1, path-dependent) dan, bila library shap terpasang, dengan
    shap.TreeExplainer;
  - memeriksa sifat aditif (base + sum SHAP = keluaran model) untuk RF & XGB;
  - memeriksa format keluaran (JSON tanpa array, teks ASCII untuk Wazuh)."""
import json
import math
import os
import sys
import time
import warnings
from itertools import combinations

warnings.filterwarnings("ignore")
import joblib
import numpy as np
import pandas as pd

EDGE = os.path.abspath(sys.argv[1])
MODELS = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else os.path.join(EDGE, "models")
sys.path.insert(0, EDGE)
import garda_xai as gx  # noqa: E402

F = ["interval_ms", "rtt_ms", "jitter_ms", "packet_rate"]
rf = joblib.load(os.path.join(MODELS, "model_rf.pkl"))
xg = joblib.load(os.path.join(MODELS, "model_xgb.pkl"))
enc = joblib.load(os.path.join(MODELS, "label_encoder.pkl"))

ok = True


def check(name, cond, detail=""):
    global ok
    print(("LULUS " if cond else "GAGAL ") + name + ("" if cond else "  -> " + str(detail)))
    ok = ok and bool(cond)


t0 = time.perf_counter()
ex = gx.EnsembleExplainer(rf, xg, enc, F)
init_ms = (time.perf_counter() - t0) * 1000
print(f"inisialisasi explainer: {init_ms:.0f} ms, daun RF: {len(ex.rf.leaf_val)}")
check("kelas positif RF = 'dos'", str(enc.inverse_transform([rf.classes_[ex.rf_col]])[0]) == "dos")

rng = np.random.default_rng(7)
X = pd.DataFrame({
    "interval_ms": rng.integers(300, 1500, 60), "rtt_ms": rng.integers(15, 500, 60),
    "jitter_ms": rng.integers(0, 300, 60), "packet_rate": np.round(rng.uniform(0.1, 130, 60), 1),
}, columns=F)
X.iloc[0] = [659, 20, 2, 1.7]      # median normal
X.iloc[1] = [700, 19, 3, 69.6]     # median DoS (packet rate tinggi)
X.iloc[2] = [650, 450, 600, 1.5]   # WiFi lambat: RTT/jitter tinggi tanpa flood
Xn = X.to_numpy(dtype=np.float64)

# ---- 1. RF: aditif terhadap predict_proba
phi, base, pred = ex.rf_shap(Xn)
pp = rf.predict_proba(X)[:, ex.rf_col]
check("RF aditif: base + sum(SHAP) = P(DoS)", np.abs(base + phi.sum(1) - pp).max() < 1e-9,
      np.abs(base + phi.sum(1) - pp).max())


# ---- 2. RF: referensi rekursif (algoritma EXPVALUE asli) pada 8 sampel
def expvalue(tree, x, S, col):
    t = tree.tree_

    def g(j):
        if t.children_left[j] == -1:
            v = t.value[j, 0, :]
            return v[col] / v.sum()
        f, a, b = t.feature[j], t.children_left[j], t.children_right[j]
        if f in S:
            return g(a) if np.float32(x[f]) <= t.threshold[j] else g(b)
        ca, cb = t.weighted_n_node_samples[a], t.weighted_n_node_samples[b]
        return (g(a) * ca + g(b) * cb) / t.weighted_n_node_samples[j]
    return g(0)


def ref_shap(x):
    M = len(F)
    val = {}
    for k in range(M + 1):
        for S in combinations(range(M), k):
            val[S] = np.mean([expvalue(e, x, set(S), ex.rf_col) for e in rf.estimators_])
    out = np.zeros(M)
    for i in range(M):
        others = [j for j in range(M) if j != i]
        for k in range(M):
            w = math.factorial(k) * math.factorial(M - k - 1) / math.factorial(M)
            for S in combinations(others, k):
                out[i] += w * (val[tuple(sorted(S + (i,)))] - val[S])
    return out


err = max(np.abs(ref_shap(Xn[i]) - phi[i]).max() for i in range(8))
check("RF = referensi rekursif TreeSHAP (8 sampel)", err < 1e-9, err)

# batch (dengan baris kembar) = per sampel
Xdup = np.vstack([Xn[:5], Xn[:5], Xn[1:2]])
pb, bb, prb = ex.rf.shap_values_batch(Xdup)
ps = np.array([ex.rf.shap_values(r)[0] for r in Xdup])
check("RF batch (baris kembar) = per sampel", np.abs(pb - ps).max() < 1e-12 and abs(bb - base) < 1e-12,
      np.abs(pb - ps).max())

try:
    import shap
    te = shap.TreeExplainer(rf, feature_perturbation="tree_path_dependent")
    sv = np.asarray(te.shap_values(X))
    sv = sv[:, :, ex.rf_col] if sv.ndim == 3 else sv
    check("RF = shap.TreeExplainer (60 sampel)", np.abs(sv - phi).max() < 1e-9, np.abs(sv - phi).max())
    sx = np.asarray(shap.TreeExplainer(xg).shap_values(X))
    px, _, _ = ex.xgb_shap(X)
    check("XGB = -shap.TreeExplainer (arah DoS)", np.abs(-sx - px).max() < 1e-4, np.abs(-sx - px).max())
except ImportError:
    print("INFO  library shap tidak terpasang: perbandingan shap dilewati (referensi rekursif tetap diuji)")

# ---- 3. XGB: aditif terhadap margin & probabilitas
import xgboost  # noqa: E402
px, bx, mx = ex.xgb_shap(X)
margin = xg.get_booster().predict(xgboost.DMatrix(X), output_margin=True)
check("XGB aditif: base + sum(SHAP) = log-odds DoS", np.abs(px.sum(1) + bx + margin).max() < 1e-4,
      np.abs(px.sum(1) + bx + margin).max())
pd_x = xg.predict_proba(X)[:, ex.xgb_pos]
check("XGB sigmoid(log-odds) = predict_proba(DoS)", np.abs(1 / (1 + np.exp(-mx)) - pd_x).max() < 1e-5)

# ---- 4. Ringkasan
win = pd.DataFrame([X.iloc[1].to_numpy()] * 10, columns=F)
t0 = time.perf_counter()
r = ex.explain(win, gx.STATIC_BASELINE, gx.STATIC_BASELINE_SOURCE, 10)
ms = (time.perf_counter() - t0) * 1000
print(f"explain 10 sampel: {ms:.1f} ms")
check("explain 10 sampel < 1000 ms", ms < 1000, ms)
check("serangan flood -> fitur utama packet_rate", r["xai_top_feature"] == "packet_rate", r["xai_top_feature"])
check("alasan memuat nilai, normal, rasio, persen", r["xai_reason"].startswith("packet_rate 69.6pps (normal 1.7, x41)"),
      r["xai_reason"])
check("xai_reason ASCII", r["xai_reason"].isascii(), r["xai_reason"])


def no_lists(o):
    if isinstance(o, list):
        return False
    if isinstance(o, dict):
        return all(no_lists(v) for v in o.values())
    return True


check("event JSON tanpa array (aman untuk decoder Wazuh)", no_lists(r))
json.dumps(r)
shares = sum(v["share"] for v in r["xai"]["features"].values())
check("total pangsa kontribusi = 100%", abs(shares - 1) < 1e-3, shares)
check("P(DoS) RF & XGB tinggi untuk flood", r["xai"]["p_dos_rf"] > 0.9 and r["xai"]["p_dos_xgb"] > 0.9, r["xai"])
tok = gx.compact_token(r)
print("  token log teks:", tok)
check("token log teks 'fitur:persen'", tok.startswith("packet_rate:86") and " " not in tok, tok)
check("token aman tanpa penjelasan", gx.compact_token(None) == "unavailable" and gx.compact_token({}) == "unavailable")
check("tanpa baseline -> kunci baseline/ratio tidak ditulis (bukan null)",
      all("baseline" not in v and "ratio" not in v
          for v in ex.explain(win, None, "", 10)["xai"]["features"].values()))
check("tidak ada nilai null di event", "null" not in json.dumps(r))

# jendela realistis: 12 sampel berbeda (tanpa baris kembar)
real = pd.DataFrame({"interval_ms": rng.integers(600, 900, 12), "rtt_ms": rng.integers(15, 60, 12),
                     "jitter_ms": rng.integers(0, 30, 12), "packet_rate": rng.uniform(40, 110, 12)}, columns=F)
t0 = time.perf_counter()
ex.explain(real, gx.STATIC_BASELINE, gx.STATIC_BASELINE_SOURCE, 12)
ms12 = (time.perf_counter() - t0) * 1000
print(f"explain 12 sampel berbeda: {ms12:.1f} ms")
check("explain 12 sampel berbeda < 1500 ms", ms12 < 1500, ms12)
if len(sys.argv) > 3:   # simpan contoh keluaran untuk uji pesan Telegram
    with open(sys.argv[3], "w", encoding="utf-8") as f:
        json.dump(r, f)

wifi = ex.explain(pd.DataFrame([X.iloc[2].to_numpy()] * 5, columns=F), gx.STATIC_BASELINE, "s")
print("  WiFi lambat:", wifi["xai_reason"], "| P(DoS) RF", wifi["xai"]["p_dos_rf"], "XGB", wifi["xai"]["p_dos_xgb"])
check("WiFi lambat -> alasan bukan packet_rate", wifi["xai_top_feature"] != "packet_rate", wifi["xai_reason"])

# ---- 5. Baseline bergulir
b = gx.RollingBaseline(F, maxlen=50, min_samples=5)
check("baseline kosong -> cadangan data latih", b.get()[1] == gx.STATIC_BASELINE_SOURCE)
for i in range(6):
    b.add([600 + i, 20, 2, 1.5])
vals, src = b.get()
check("baseline bergulir terisi", src == "rolling_normal_n6" and vals["rtt_ms"] == 20.0, (vals, src))

print("SEMUA LULUS" if ok else "ADA YANG GAGAL")
sys.exit(0 if ok else 1)
