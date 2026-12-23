#!/usr/bin/env python3
"""
GARDA-IoT · penjelasan alert (Explainable AI) untuk ensemble RF + XGBoost
=========================================================================
Setiap DoS yang dikonfirmasi (dan setiap konfirmasi yang DITAHAN gerbang
bukti trafik) diberi alasan: fitur mana yang membuat kedua model memutuskan
"DoS", seberapa besar kontribusinya, dan seberapa jauh nilainya dari kondisi
normal. Contoh: "packet_rate 142 pps (normal 1.7, x84) 61%".

Metode (dapat dirujuk di paper):
  * Nilai SHAP TreeSHAP "path-dependent" yang EKSAK untuk kedua model
    (Lundberg et al., 2018/2020). Ekspektasi bersyarat E[f(x) | x_S] dihitung
    dengan menelusuri pohon: fitur di S mengikuti cabang x, fitur di luar S
    dirata-rata dengan bobot cover (jumlah sampel latih) tiap cabang.
      - Random Forest: karena hanya ada M = 4 fitur, semua 2^M = 16 koalisi
        dihitung langsung lalu digabung dengan bobot Shapley. Hasilnya identik
        dengan shap.TreeExplainer(feature_perturbation="tree_path_dependent"),
        diverifikasi oleh test_xai.py (selisih < 1e-9). Satuan: probabilitas
        P(DoS).
      - XGBoost: TreeSHAP bawaan XGBoost (Booster.predict(pred_contribs=True)),
        satuan log-odds DoS.
    Sifat aditif terjamin: base + sum(SHAP) = keluaran model.
  * Atribusi tingkat jendela: SHAP dirata-rata pada sampel "DOS INDICATED"
    dalam jendela konfirmasi (K sampel terakhir), bukan satu sampel saja.
  * Pangsa kontribusi ensemble per fitur = rata-rata pangsa |SHAP| RF dan XGB
    (masing-masing dinormalisasi ke 1), karena satuan kedua model berbeda.
  * Deviasi: median nilai fitur dalam jendela dibanding baseline normal
    (median bergulir sampel NORMAL terbaru; cadangan: median data latih).

Modul ini tidak bergantung pada library shap (tidak perlu dipasang di Pi)
dan tidak pernah boleh menghentikan pipeline deteksi: semua kegagalan
ditangkap oleh pemanggil (server.py).
"""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from itertools import combinations

import numpy as np

XAI_VERSION = 1
METHOD = "TreeSHAP path-dependent (exact) RF+XGB"

# Baseline cadangan bila baseline bergulir belum terisi: median baris
# label_aktual=normal & final_status=NORMAL di dataset_realtime_log.csv
# (Raspberry Pi, 21-12-2026, n=124727).
STATIC_BASELINE = {"interval_ms": 659.0, "rtt_ms": 20.0, "jitter_ms": 2.0, "packet_rate": 1.7}
STATIC_BASELINE_SOURCE = "training_median_n124727"

LABELS = {"interval_ms": "interval", "rtt_ms": "RTT", "jitter_ms": "jitter", "packet_rate": "packet rate"}
UNITS = {"interval_ms": "ms", "rtt_ms": "ms", "jitter_ms": "ms", "packet_rate": "pps"}
# Rasio terhadap normal hanya ditampilkan bila baseline cukup besar agar
# tidak menyesatkan (mis. jitter normal 0-2 ms).
MIN_BASELINE_FOR_RATIO = {"interval_ms": 50.0, "rtt_ms": 2.0, "jitter_ms": 5.0, "packet_rate": 0.5}


def _fmt_value(feature: str, value: float) -> str:
    if value is None or not math.isfinite(value):
        return "?"
    if feature == "packet_rate":
        return f"{value:.1f}"
    return f"{value:.0f}"


def _fmt_ratio(ratio: float | None) -> str:
    if ratio is None:
        return ""
    if ratio >= 10:
        return f"x{ratio:.0f}"
    return f"x{ratio:.1f}"


class _ForestPathShap:
    """TreeSHAP path-dependent eksak untuk RandomForestClassifier (sklearn).

    Untuk setiap daun L dan koalisi S, bobot jalur = hasil kali faktor tiap
    cabang di jalur akar->L: 1[x mengikuti cabang] bila fitur cabang ada di S,
    rasio cover anak/induk bila tidak. Karena faktor dikelompokkan per fitur,
    bobot = prod_f (f in S ? A_f(x) : B_f), dengan
      A_f(x) = 1[lo_f < x_f <= hi_f]   (x memenuhi semua syarat fitur f di jalur)
      B_f    = prod rasio cover cabang yang memisah pada fitur f.
    lo/hi/B dihitung sekali saat inisialisasi, jadi penjelasan satu sampel
    hanya beberapa operasi vektor (beberapa ms untuk ~15 ribu daun)."""

    def __init__(self, model_rf, class_col: int, n_features: int):
        self.M = n_features
        M = n_features
        lo_all, hi_all, b_all, val_all = [], [], [], []
        self.n_trees = len(model_rf.estimators_)
        for est in model_rf.estimators_:
            t = est.tree_
            cl, cr = t.children_left, t.children_right
            feat, thr = t.feature, t.threshold
            cover = t.weighted_n_node_samples.astype(np.float64)
            val = t.value[:, 0, :].astype(np.float64)
            stack = [(0, np.full(M, -np.inf), np.full(M, np.inf), np.ones(M))]
            while stack:
                node, lo, hi, b = stack.pop()
                if cl[node] == -1:
                    tot = float(val[node].sum()) or 1.0
                    lo_all.append(lo)
                    hi_all.append(hi)
                    b_all.append(b)
                    val_all.append(val[node, class_col] / tot)
                    continue
                f = int(feat[node])
                th = float(thr[node])
                c_node = max(float(cover[node]), 1e-300)
                # kiri: x <= threshold
                hl = hi.copy()
                hl[f] = min(hl[f], th)
                bl = b.copy()
                bl[f] *= float(cover[cl[node]]) / c_node
                stack.append((int(cl[node]), lo, hl, bl))
                # kanan: x > threshold
                lr = lo.copy()
                lr[f] = max(lr[f], th)
                br = b.copy()
                br[f] *= float(cover[cr[node]]) / c_node
                stack.append((int(cr[node]), lr, hi, br))
        # Disimpan per fitur (M, daun) agar operasi vektor berjalan di memori kontigu.
        self.lo = np.ascontiguousarray(np.array(lo_all).T)
        self.hi = np.ascontiguousarray(np.array(hi_all).T)
        self.b = np.ascontiguousarray(np.array(b_all).T)
        self.leaf_val = np.array(val_all)   # (daun,)
        # Koalisi S sebagai bitmask: in_s[f, s] = fitur f ada di S.
        n_sub = 1 << self.M
        self.in_s = np.array([[(s >> f) & 1 for s in range(n_sub)] for f in range(self.M)], dtype=bool)
        self.weights = []  # (fitur, mask tanpa fitur, bobot Shapley)
        for f in range(self.M):
            others = [g for g in range(self.M) if g != f]
            for k in range(self.M):
                w = math.factorial(k) * math.factorial(self.M - k - 1) / math.factorial(self.M)
                for comb in combinations(others, k):
                    mask = 0
                    for g in comb:
                        mask |= 1 << g
                    self.weights.append((f, mask, w))

    def coalition_values_batch(self, X: np.ndarray) -> np.ndarray:
        """E[f(x) | x_S] untuk 2^M koalisi S tiap sampel: hasil (n, 2^M),
        rata-rata seluruh pohon. Bit f indeks koalisi = 1 berarti f di S."""
        # sklearn membandingkan X float32 dengan threshold float64: samakan.
        X32 = np.atleast_2d(np.asarray(X, dtype=np.float32)).astype(np.float64)
        n_leaf = len(self.leaf_val)
        out = np.empty((X32.shape[0], 1 << self.M), dtype=np.float64)
        w = np.empty((1 << self.M, n_leaf), dtype=np.float64)
        cond = np.empty(n_leaf, dtype=bool)
        a_f = np.empty(n_leaf, dtype=np.float64)
        for i, x in enumerate(X32):
            # Bobot dibangun bertahap di tempat (tanpa alokasi baru): setelah
            # fitur f, baris s+2^f = baris s x A_f (f di S), baris s x= B_f.
            w[0] = 1.0
            size = 1
            for f in range(self.M):
                np.greater(x[f], self.lo[f], out=cond)
                a_f[:] = cond
                np.less_equal(x[f], self.hi[f], out=cond)
                a_f *= cond
                np.multiply(w[:size], a_f, out=w[size:2 * size])
                w[:size] *= self.b[f]
                size *= 2
            out[i] = w @ self.leaf_val
        return out / self.n_trees

    def coalition_values(self, x: np.ndarray) -> np.ndarray:
        """Versi satu sampel: hasil (2^M,)."""
        return self.coalition_values_batch(np.asarray(x)[None, :])[0]

    def _phi_from_v(self, v: np.ndarray) -> np.ndarray:
        """v: (n, 2^M) -> SHAP (n, M) dengan bobot Shapley."""
        phi = np.zeros((v.shape[0], self.M), dtype=np.float64)
        for f, mask, w in self.weights:
            phi[:, f] += w * (v[:, mask | (1 << f)] - v[:, mask])
        return phi

    def shap_values(self, x: np.ndarray) -> tuple[np.ndarray, float, float]:
        v = self.coalition_values(x)
        phi = self._phi_from_v(v[None, :])[0]
        return phi, float(v[0]), float(v[-1])

    def shap_values_batch(self, X: np.ndarray) -> tuple[np.ndarray, float, np.ndarray]:
        """SHAP untuk banyak sampel sekaligus. Baris identik (umum saat flood:
        nilai fitur berulang) dihitung sekali. Kembalikan (phi (n,M), base,
        prediksi (n,))."""
        X = np.atleast_2d(np.asarray(X, dtype=np.float64))
        if X.shape[0] == 0:
            return np.zeros((0, self.M)), float("nan"), np.zeros(0)
        X32 = X.astype(np.float32)
        uniq, inverse = np.unique(X32, axis=0, return_inverse=True)
        inverse = np.asarray(inverse).reshape(-1)
        v = self.coalition_values_batch(uniq)
        phi = self._phi_from_v(v)
        return phi[inverse], float(v[0, 0]), v[inverse, -1]


class EnsembleExplainer:
    """Penjelas SHAP untuk ensemble RF + XGBoost GARDA (kelas positif = dos)."""

    def __init__(self, model_rf, model_xgb, encoder, feature_names, positive_label="dos"):
        self.features = list(feature_names)
        self.M = len(self.features)
        classes = [str(c).strip().lower() for c in encoder.classes_]
        pos_code = classes.index(positive_label)
        rf_classes = list(model_rf.classes_)
        if pos_code in rf_classes:
            rf_col = rf_classes.index(pos_code)
        else:
            rf_col = [str(c).strip().lower() for c in rf_classes].index(positive_label)
        self.rf_col = rf_col
        self.model_rf = model_rf
        self.rf = _ForestPathShap(model_rf, rf_col, self.M)

        self.model_xgb = model_xgb
        self.booster = model_xgb.get_booster()
        objective = str(model_xgb.get_params().get("objective") or "")
        xgb_classes = list(getattr(model_xgb, "classes_", [0, 1]))
        if pos_code in xgb_classes:
            self.xgb_pos = xgb_classes.index(pos_code)
        else:
            self.xgb_pos = [str(c).strip().lower() for c in xgb_classes].index(positive_label)
        self.xgb_multi = objective.startswith("multi:")
        # binary:logistic -> margin = log-odds kelas classes_[1]
        self.xgb_sign = 1.0 if (self.xgb_multi or self.xgb_pos == 1) else -1.0

    # ---------------------------------------------------------- per model
    def rf_shap(self, X: np.ndarray):
        return self.rf.shap_values_batch(X)

    def xgb_shap(self, X_df):
        import xgboost as xgb
        dm = xgb.DMatrix(X_df)
        contrib = self.booster.predict(dm, pred_contribs=True)
        if contrib.ndim == 3:  # multi-kelas: (n, kelas, M+1)
            contrib = contrib[:, self.xgb_pos, :]
        contrib = contrib * self.xgb_sign
        phi = contrib[:, : self.M]
        base = float(contrib[0, self.M]) if len(contrib) else float("nan")
        margin = contrib.sum(axis=1)
        return phi, base, margin

    # ---------------------------------------------------------- ringkasan
    def explain(self, X_df, baseline: dict | None = None, baseline_source: str = "",
                window: int | None = None) -> dict:
        """X_df: DataFrame (n x M, urutan kolom = feature_names). Kembalikan
        dict siap dikirim sebagai field event (JSON, tanpa array)."""
        t0 = time.perf_counter()
        X = X_df[self.features].to_numpy(dtype=np.float64)
        if X.shape[0] == 0:
            raise ValueError("explain() butuh minimal satu sampel")
        phi_rf, base_rf, p_rf = self.rf_shap(X)
        phi_x, base_x, m_x = self.xgb_shap(X_df[self.features])
        mrf = phi_rf.mean(axis=0)
        mx = phi_x.mean(axis=0)
        srf = np.abs(mrf) / max(float(np.abs(mrf).sum()), 1e-12)
        sx = np.abs(mx) / max(float(np.abs(mx).sum()), 1e-12)
        share = (srf + sx) / 2.0
        signed = mrf / max(float(np.abs(mrf).sum()), 1e-12) + mx / max(float(np.abs(mx).sum()), 1e-12)
        med = np.median(X, axis=0)
        baseline = baseline or {}
        order = sorted(range(self.M), key=lambda i: -share[i])
        feats = {}
        for i, f in enumerate(self.features):
            b = baseline.get(f)
            if b is not None:
                b = float(b)
                if not math.isfinite(b):
                    b = None
            info = {
                "value": round(float(med[i]), 2),
                "share": round(float(share[i]), 4),
                "direction": "dos" if signed[i] > 0 else "normal",
                "shap_rf": round(float(mrf[i]), 6),
                "shap_xgb": round(float(mx[i]), 6),
                "rank": order.index(i) + 1,
            }
            # Kunci tanpa nilai tidak ditulis (bukan null) agar aman untuk
            # decoder JSON Wazuh dan mapping indexer.
            if b is not None:
                info["baseline"] = round(b, 2)
                if b >= MIN_BASELINE_FOR_RATIO.get(f, 1e-9):
                    info["ratio"] = round(float(med[i]) / b, 2)
            feats[f] = info
        reasons = []
        for i in order:
            f = self.features[i]
            info = feats[f]
            if info["direction"] != "dos" or info["share"] < 0.05:
                continue
            reasons.append(self._reason_text(f, info))
        if not reasons:  # semua fitur kecil: tampilkan teratas saja
            f = self.features[order[0]]
            reasons.append(self._reason_text(f, feats[f]))
        top = self.features[order[0]]
        p_xgb = 1.0 / (1.0 + np.exp(-m_x))
        return {
            "xai_top_feature": top,
            "xai_top_share": round(float(share[order[0]]), 4),
            "xai_reason": "; ".join(reasons[:3]),
            "xai": {
                "version": XAI_VERSION,
                "method": METHOD,
                "window_samples": int(window if window is not None else len(X)),
                "rank": ",".join(self.features[i] for i in order),
                "p_dos_rf": round(float(np.mean(p_rf)), 4),
                "p_dos_xgb": round(float(np.mean(p_xgb)), 4),
                "base_rf": round(float(base_rf), 6),
                "base_xgb": round(float(base_x), 6),
                "baseline_source": baseline_source or "none",
                "compute_ms": round((time.perf_counter() - t0) * 1000, 1),
                "features": feats,
            },
        }

    @staticmethod
    def _reason_text(feature: str, info: dict) -> str:
        """Teks ASCII ringkas untuk Wazuh/log: 'packet_rate 142.0pps (normal 1.7, x84) 61%'."""
        unit = UNITS.get(feature, "")
        parts = [f"{feature} {_fmt_value(feature, info['value'])}{unit}"]
        inner = []
        if info.get("baseline") is not None:
            inner.append(f"normal {_fmt_value(feature, info['baseline'])}")
        if info.get("ratio") is not None:
            inner.append(_fmt_ratio(info["ratio"]))
        if inner:
            parts.append("(" + ", ".join(inner) + ")")
        parts.append(f"{info['share'] * 100:.0f}%")
        return " ".join(parts)


def compact_token(result: dict | None, max_items: int = 3) -> str:
    """Ringkasan satu kata untuk log teks Wazuh (ids_alerts.log), mis.
    'packet_rate:86,rtt_ms:9'. Hanya fitur yang mendorong ke arah DoS
    (pangsa >= 5%). Tanpa penjelasan -> 'unavailable'."""
    xai = (result or {}).get("xai") if isinstance(result, dict) else None
    if not isinstance(xai, dict) or not isinstance(xai.get("features"), dict):
        return "unavailable"
    feats = xai["features"]
    order = [f for f in str(xai.get("rank", "")).split(",") if f in feats] or list(feats)
    parts = []
    for f in order:
        info = feats.get(f) or {}
        share = float(info.get("share") or 0)
        if info.get("direction") != "dos" or share < 0.05:
            continue
        parts.append(f"{f}:{share * 100:.0f}")
        if len(parts) >= max_items:
            break
    return ",".join(parts) or "unavailable"


class RollingBaseline:
    """Median bergulir fitur dari sampel yang dinilai NORMAL oleh kedua model
    dan state machine. Thread-safe."""

    def __init__(self, features, maxlen: int = 300, min_samples: int = 30,
                 static: dict | None = None, static_source: str = STATIC_BASELINE_SOURCE):
        self.features = list(features)
        self.buf = deque(maxlen=max(1, int(maxlen)))
        self.min_samples = max(1, int(min_samples))
        self.static = dict(static or STATIC_BASELINE)
        self.static_source = static_source
        self.lock = threading.Lock()

    def add(self, row) -> None:
        with self.lock:
            self.buf.append(tuple(float(v) for v in row))

    def get(self) -> tuple[dict, str]:
        with self.lock:
            rows = list(self.buf)
        if len(rows) >= self.min_samples:
            med = np.median(np.array(rows, dtype=np.float64), axis=0)
            return {f: float(med[i]) for i, f in enumerate(self.features)}, f"rolling_normal_n{len(rows)}"
        return dict(self.static), self.static_source
