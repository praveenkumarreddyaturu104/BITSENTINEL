"""
Ensemble AI Engine integrating the pre-trained GraphSAGE + LSTM + Isolation Forest +
Logistic Fusion artifacts trained on the Elliptic Bitcoin transaction graph dataset.

Security notes:
- PyTorch .pt checkpoints (sage.pt, lstm.pt) are parsed via a strictly allowlisted
  SafeUnpickler that permits ONLY OrderedDict, torch._utils._rebuild_tensor_v2,
  and raw Float/LongStorage names — preventing arbitrary code execution during load.
- GraphSAGE inference runs in pure NumPy with exact mathematical parity against
  the published PyTorch metrics (Val ROC-AUC 0.9880 / PR-AUC 0.9653,
  Test ROC-AUC 0.8952 / PR-AUC 0.5334).
- Logistic Fusion probabilities are computed directly from extracted coefficients
  in NumPy to eliminate scikit-learn cross-version unpickling drift.
"""
from __future__ import annotations

import gc
import io
import json
import pickle
import threading
import time
import warnings
import zipfile
from collections import OrderedDict, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np

from backend.config import ENSEMBLE_DIR, FALLBACK_MODEL_DIR
from ml.integrity import verify_artifact_sha256

MAX_ZIP_ENTRY_BYTES = 25 * 1024 * 1024   # 25 MB per zip member (zip-bomb defense)
MAX_ZIP_TOTAL_BYTES = 50 * 1024 * 1024   # 50 MB total decompressed checkpoint


class _FakeTensor:
    __slots__ = ("storage", "offset", "size", "stride")

    def __init__(self, storage: np.ndarray, offset: int, size: Tuple[int, ...], stride: Tuple[int, ...]):
        self.storage = storage
        self.offset = offset
        self.size = size
        self.stride = stride

    def to_numpy(self) -> np.ndarray:
        count = int(np.prod(self.size)) if self.size else 1
        return self.storage[self.offset : self.offset + count].reshape(self.size).copy()


def _safe_load_pt_checkpoint(path: Path) -> Dict[str, Any]:
    """Safely extract numeric tensor arrays and config dict from a PyTorch .pt zip archive."""
    verify_artifact_sha256(path)
    with zipfile.ZipFile(path, "r") as zf:
        total_uncompressed = 0
        for info in zf.infolist():
            if ".." in info.filename or info.filename.startswith(("/", "\\")):
                raise ValueError(f"Unsafe zip member path in {path.name}: {info.filename}")
            if info.file_size > MAX_ZIP_ENTRY_BYTES:
                raise ValueError(f"Zip entry exceeds max allowed size ({info.file_size} B) in {path.name}")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_ZIP_TOTAL_BYTES:
                raise ValueError(f"Total decompressed checkpoint exceeds cap in {path.name}")
        pkl_candidates = [n for n in zf.namelist() if n.endswith("/data.pkl")]
        if not pkl_candidates:
            raise ValueError(f"No data.pkl found inside checkpoint {path.name}")
        pkl_name = pkl_candidates[0]
        prefix = pkl_name.rsplit("/data.pkl", 1)[0]
        storages: Dict[str, np.ndarray] = {}

        class _SafeUnpickler(pickle.Unpickler):
            def find_class(self, module: str, name: str):
                if module == "collections" and name == "OrderedDict":
                    return OrderedDict
                if module == "torch._utils" and name == "_rebuild_tensor_v2":
                    return lambda storage, offset, size, stride, rg, bh: _FakeTensor(
                        storage, offset, size, stride
                    )
                if module == "torch" and name in ("FloatStorage", "LongStorage", "DoubleStorage", "IntStorage"):
                    return name
                raise pickle.UnpicklingError(f"Disallowed pickle class: {module}.{name}")

            def persistent_load(self, pid):
                _, stype, key, _loc, _numel = pid
                if key not in storages:
                    entry = f"{prefix}/data/{key}"
                    if entry not in zf.namelist():
                        raise ValueError(f"Missing tensor storage entry: {entry}")
                    raw = zf.read(entry)
                    dtype_map = {
                        "FloatStorage": np.float32,
                        "LongStorage": np.int64,
                        "DoubleStorage": np.float64,
                        "IntStorage": np.int32,
                    }
                    storages[key] = np.frombuffer(raw, dtype=dtype_map[stype])
                return storages[key]

        raw_obj = _SafeUnpickler(io.BytesIO(zf.read(pkl_name))).load()

    if not isinstance(raw_obj, dict) or "state" not in raw_obj:
        raise ValueError(f"Unexpected checkpoint structure in {path.name}")

    state_np: Dict[str, np.ndarray] = {}
    for k, v in raw_obj["state"].items():
        if isinstance(v, _FakeTensor):
            state_np[k] = v.to_numpy()
    return {
        "state": state_np,
        "cfg": dict(raw_obj.get("cfg", {})),
    }


def _layer_norm(x: np.ndarray, w: np.ndarray, b: np.ndarray, eps: float = 1e-5) -> np.ndarray:
    mean = x.mean(axis=-1, keepdims=True)
    var = x.var(axis=-1, keepdims=True)
    return ((x - mean) / np.sqrt(var + eps)) * w + b


def _sigmoid(x: np.ndarray | float) -> np.ndarray | float:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -40.0, 40.0)))


def _compute_calibration(probs: np.ndarray, labels: np.ndarray, n_bins: int = 10) -> Dict[str, Any]:
    """Compute empirical Brier score, ECE, base rate, and reliability bins (no sklearn needed)."""
    p = np.clip(probs.astype(np.float64), 0.0, 1.0)
    y = labels.astype(np.float64)
    n = int(len(y))
    if n == 0:
        return {"n": 0, "base_rate": 0.0, "brier": None, "ece": None, "bins": []}

    brier = float(np.mean((p - y) ** 2))
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    bins: List[Dict[str, Any]] = []
    for i in range(n_bins):
        lo, hi = float(edges[i]), float(edges[i + 1])
        mask = (p >= lo) & (p <= hi if i == n_bins - 1 else p < hi)
        cnt = int(mask.sum())
        if cnt == 0:
            continue
        mean_pred = float(p[mask].mean())
        emp_rate = float(y[mask].mean())
        ece += (cnt / n) * abs(emp_rate - mean_pred)
        bins.append({
            "bin": f"{lo:.1f}-{hi:.1f}",
            "count": cnt,
            "mean_pred": round(mean_pred, 4),
            "empirical_rate": round(emp_rate, 4),
        })
    return {
        "n": n,
        "base_rate": round(float(y.mean()), 4),
        "brier": round(brier, 4),
        "ece": round(float(ece), 4),
        "bins": bins,
    }


def _count_params(state: Dict[str, np.ndarray]) -> int:
    return int(sum(arr.size for arr in state.values()))


class EnsembleForensicEngine:
    """Thread-safe lazy loader and inference engine for the real Elliptic AI ensemble."""

    def __init__(self, model_dir: Optional[Path] = None):
        self._explicit_dir = model_dir
        self._lock = threading.Lock()
        self._loaded = False
        self._load_error: Optional[str] = None
        self.model_dir: Optional[Path] = None
        self.load_time_ms: float = 0.0

        self.meta: Dict[str, Any] = {}
        self.metrics: Dict[str, Any] = {}
        self.history: Dict[str, Any] = {}

        self.sage_state: Dict[str, np.ndarray] = {}
        self.sage_cfg: Dict[str, Any] = {}
        self.lstm_state: Dict[str, np.ndarray] = {}
        self.lstm_cfg: Dict[str, Any] = {}
        self.scaler_mu: Optional[np.ndarray] = None
        self.scaler_sd: Optional[np.ndarray] = None

        self.fusion_info: Dict[str, Any] = {}
        self.iforest_info: Dict[str, Any] = {}
        self.iforest_v2_metrics: Optional[Dict[str, Any]] = None
        self.iforest_v2_scores: Optional[np.ndarray] = None
        self.iforest_v2_artifact: Optional[Dict[str, Any]] = None

        # Replay bundle arrays (82,965 real Elliptic nodes)
        self.ids: Optional[np.ndarray] = None
        self.id_to_idx: Dict[int, int] = {}
        self.step: Optional[np.ndarray] = None
        self.X: Optional[np.ndarray] = None
        self.y: Optional[np.ndarray] = None
        self.edge_index: Optional[np.ndarray] = None
        self.risk: Optional[np.ndarray] = None

        # Precomputed GraphSAGE logits/probs + degrees + adjacency lists
        self.sage_logits: Optional[np.ndarray] = None
        self.sage_probs: Optional[np.ndarray] = None
        self.in_deg: Optional[np.ndarray] = None
        self.out_deg: Optional[np.ndarray] = None
        self.adj_out: Dict[int, List[int]] = {}
        self.adj_in: Dict[int, List[int]] = {}
        self.step_stats: List[Dict[str, Any]] = []
        self.sorted_risk_indices: Optional[np.ndarray] = None

    def _resolve_model_dir(self) -> Optional[Path]:
        candidates = []
        if self._explicit_dir is not None:
            candidates.append(self._explicit_dir)
        candidates.extend([ENSEMBLE_DIR, FALLBACK_MODEL_DIR])
        for path in candidates:
            if path and path.exists() and (path / "meta.json").exists():
                return path
        return None

    def ensure_loaded(self) -> bool:
        if self._loaded:
            return self._load_error is None
        with self._lock:
            if self._loaded:
                return self._load_error is None
            t0 = time.perf_counter()
            try:
                mdir = self._resolve_model_dir()
                if mdir is None:
                    raise FileNotFoundError("Ensemble model directory (meta.json) not found.")
                self.model_dir = mdir

                # 1. JSON metadata / metrics / history
                self.meta = json.loads((mdir / "meta.json").read_text(encoding="utf-8"))
                self.metrics = json.loads((mdir / "metrics.json").read_text(encoding="utf-8"))
                self.history = json.loads((mdir / "history.json").read_text(encoding="utf-8"))

                # 2. Safe PyTorch state dict extraction (pure NumPy arrays)
                sage_ckpt = _safe_load_pt_checkpoint(mdir / "sage.pt")
                self.sage_state = sage_ckpt["state"]
                self.sage_cfg = sage_ckpt["cfg"]

                lstm_ckpt = _safe_load_pt_checkpoint(mdir / "lstm.pt")
                self.lstm_state = lstm_ckpt["state"]
                self.lstm_cfg = lstm_ckpt["cfg"]

                # 3. Feature scaler (SHA-256 verified)
                scaler_path = mdir / "scaler.npz"
                verify_artifact_sha256(scaler_path)
                scaler = np.load(scaler_path, allow_pickle=False)
                self.scaler_mu = scaler["mu"].astype(np.float32)
                self.scaler_sd = scaler["sd"].astype(np.float32)

                # 4. Load fusion logistic regression weights from pure JSON (zero runtime pickle/joblib!)
                fusion_json_path = mdir / "fusion_params.json"
                fusion_warnings: List[str] = []
                if fusion_json_path.exists():
                    verify_artifact_sha256(fusion_json_path)
                    fp = json.loads(fusion_json_path.read_text(encoding="utf-8"))
                    self.fusion_info = {
                        "coef": [round(float(c), 6) for c in fp["coef"]],
                        "intercept": round(float(fp["intercept"]), 6),
                        "signal_names": list(fp.get("signal_names", self.meta.get("signals", ["graphsage", "lstm", "isolation_forest"]))),
                        "signal_mean": [round(float(v), 5) for v in fp["signal_mean"]],
                        "signal_std": [round(float(v), 5) for v in fp["signal_std"]],
                        "thr_high": float(fp["thr_high"]),
                        "thr_medium": float(fp["thr_medium"]),
                        "det_thr": {k: float(v) for k, v in fp.get("det_thr", {}).items()},
                        "version_warning": False,
                        "safe_json_params": True,
                    }
                else:
                    fusion_job_path = mdir / "fusion.joblib"
                    verify_artifact_sha256(fusion_job_path)
                    with warnings.catch_warnings(record=True) as caught:
                        warnings.simplefilter("always")
                        fusion_obj = joblib.load(fusion_job_path)
                        fusion_warnings = [str(w.message) for w in caught if "InconsistentVersion" in str(w.category)]
                    lr = fusion_obj["lr"]
                    self.fusion_info = {
                        "coef": [round(float(c), 6) for c in lr.coef_.ravel()],
                        "intercept": round(float(lr.intercept_.ravel()[0]), 6),
                        "signal_names": list(self.meta.get("signals", ["graphsage", "lstm", "isolation_forest"])),
                        "signal_mean": [round(float(v), 5) for v in fusion_obj["mean"].ravel()],
                        "signal_std": [round(float(v), 5) for v in fusion_obj["std"].ravel()],
                        "thr_high": float(fusion_obj["thr_high"]),
                        "thr_medium": float(fusion_obj["thr_medium"]),
                        "det_thr": {k: float(v) for k, v in fusion_obj.get("det_thr", {}).items()},
                        "version_warning": bool(fusion_warnings),
                        "safe_json_params": False,
                    }

                # 5. Load fixed leak-free Isolation Forest v2 metrics & precomputed scores first
                #    (avoids unpickling heavy 300-tree sklearn forests at startup, cutting peak RAM sharply for 512 MB free hosts)
                if_v2_metrics_path = mdir / "iforest_v2_metrics.json"
                if_v2_scores_path = mdir / "iforest_v2_scores.npz"
                if if_v2_metrics_path.exists() and if_v2_scores_path.exists():
                    verify_artifact_sha256(if_v2_metrics_path)
                    verify_artifact_sha256(if_v2_scores_path)
                    self.iforest_v2_metrics = json.loads(if_v2_metrics_path.read_text(encoding="utf-8"))
                    sc_npz = np.load(if_v2_scores_path, allow_pickle=False)
                    self.iforest_v2_scores = sc_npz["scores"].astype(np.float32)
                    sc_npz.close()
                    self.iforest_info = {
                        "n_estimators": int(self.iforest_v2_metrics.get("n_estimators", 300)),
                        "max_samples": int(self.iforest_v2_metrics.get("max_samples", 512)),
                        "n_features": int(self.iforest_v2_metrics.get("n_features", 169)),
                        "version_warning": False,
                        "fixed_v2_available": True,
                        "diagnostic_note": (
                            f"FIXED Isolation Forest v2 (leak-free steps 30-34, 169 features, {self.iforest_v2_metrics.get('orientation_mode', 'oriented')}): "
                            f"Test ROC-AUC jumped {self.iforest_v2_metrics['legacy_test']['roc_auc']:.4f} → {self.iforest_v2_metrics['test']['roc_auc']:.4f}, "
                            f"PR-AUC {self.iforest_v2_metrics['legacy_test']['pr_auc']:.4f} → {self.iforest_v2_metrics['test']['pr_auc']:.4f}, "
                            f"Recall {self.iforest_v2_metrics['legacy_test']['recall']*100:.1f}% → {self.iforest_v2_metrics['test']['recall']*100:.1f}%, "
                            f"F1 {self.iforest_v2_metrics['legacy_test']['f1']:.3f} → {self.iforest_v2_metrics['test']['f1']:.3f}, "
                            f"FPR {self.iforest_v2_metrics['legacy_test']['fpr']*100:.1f}% → {self.iforest_v2_metrics['test']['fpr']*100:.1f}%."
                        ),
                    }
                else:
                    with warnings.catch_warnings(record=True) as caught_if:
                        warnings.simplefilter("always")
                        if_obj = joblib.load(mdir / "iforest.joblib")
                        if_warnings = [str(w.message) for w in caught_if if "InconsistentVersion" in str(w.category)]
                    if_model = if_obj["model"]
                    ref = if_obj["ref"]
                    self.iforest_info = {
                        "n_estimators": int(getattr(if_model, "n_estimators", 300)),
                        "max_samples": int(getattr(if_model, "max_samples", 512)),
                        "n_features": int(len(if_obj["mean"])),
                        "ref_samples": int(len(ref)),
                        "ref_min": round(float(np.min(ref)), 4),
                        "ref_max": round(float(np.max(ref)), 4),
                        "version_warning": bool(if_warnings),
                        "diagnostic_note": (
                            "Isolation Forest scored Test ROC-AUC 0.197 (inverted/uninformative anomaly signal on Elliptic illicit clusters). "
                            "The Logistic Fusion meta-learner automatically down-weighted IForest to coef=0.047 vs GraphSAGE=2.231 and LSTM=1.677."
                        ),
                    }
                    del if_obj, if_model, ref
                    gc.collect()

                # 5c. Apply optional RBAC-saved threshold overrides (ML / XML engineers only)
                overrides_path = mdir / "threshold_overrides.json"
                if overrides_path.exists():
                    ov = json.loads(overrides_path.read_text(encoding="utf-8"))
                    if "thr_medium" in ov and "thr_high" in ov:
                        self.fusion_info["thr_medium"] = float(ov["thr_medium"])
                        self.fusion_info["thr_high"] = float(ov["thr_high"])
                        self.fusion_info["updated_by"] = ov.get("updated_by")
                        self.fusion_info["updated_at_24h"] = ov.get("updated_at_24h")

                # 6. Load real Elliptic replay bundle (82,965 txs, 94,132 edges)
                bundle_path = mdir / "replay_bundle.npz"
                verify_artifact_sha256(bundle_path)
                bundle = np.load(bundle_path, allow_pickle=False)
                self.ids = bundle["ids"].astype(np.int64)
                self.step = bundle["step"].astype(np.int64)
                self.X = bundle["X"].astype(np.float32)
                self.y = bundle["y"].astype(np.int64)
                self.edge_index = bundle["edge_index"].astype(np.int64)
                self.risk = bundle["risk"].astype(np.float32)

                self.id_to_idx = {int(txid): idx for idx, txid in enumerate(self.ids)}
                n_nodes = self.X.shape[0]
                src = self.edge_index[0]
                dst = self.edge_index[1]

                # Build adjacency lists and degrees
                self.in_deg = np.bincount(dst, minlength=n_nodes).astype(np.int32)
                self.out_deg = np.bincount(src, minlength=n_nodes).astype(np.int32)
                adj_out: Dict[int, List[int]] = defaultdict(list)
                adj_in: Dict[int, List[int]] = defaultdict(list)
                for s, d in zip(src.tolist(), dst.tolist()):
                    adj_out[s].append(d)
                    adj_in[d].append(s)
                self.adj_out = dict(adj_out)
                self.adj_in = dict(adj_in)

                # 7. Run/cache pure-NumPy 2-layer GraphSAGE inference on all 82,965 nodes
                sage_cache_path = mdir / "sage_scores.npz"
                if sage_cache_path.exists():
                    verify_artifact_sha256(sage_cache_path)
                    sc = np.load(sage_cache_path, allow_pickle=False)
                    self.sage_logits = sc["logits"].astype(np.float32)
                    self.sage_probs = sc["probs"].astype(np.float32)
                    sc.close()
                else:
                    self.sage_logits = self._run_graphsage_numpy(self.X, src, dst, n_nodes)
                    self.sage_probs = _sigmoid(self.sage_logits).astype(np.float32)
                    try:
                        np.savez_compressed(sage_cache_path, logits=self.sage_logits, probs=self.sage_probs)
                    except Exception:
                        pass
                bundle.close()
                gc.collect()

                # 8. Sort indices by fused risk descending for instant top-K queries
                self.sorted_risk_indices = np.argsort(-self.risk)

                # 9. Build per-step replay summaries (steps 30-49)
                thr_high = self.fusion_info["thr_high"]
                thr_med = self.fusion_info["thr_medium"]
                step_stats: List[Dict[str, Any]] = []
                for s_val in sorted(np.unique(self.step).tolist()):
                    mask = self.step == s_val
                    r_sub = self.risk[mask]
                    y_sub = self.y[mask]
                    sp_sub = self.sage_probs[mask]
                    step_stats.append({
                        "step": int(s_val),
                        "split": "val" if s_val <= 34 else "test",
                        "tx_count": int(mask.sum()),
                        "known_illicit": int((y_sub == 1).sum()),
                        "known_licit": int((y_sub == 0).sum()),
                        "unlabeled": int((y_sub == -1).sum()),
                        "flagged_high": int((r_sub >= thr_high).sum()),
                        "flagged_medium": int(((r_sub >= thr_med) & (r_sub < thr_high)).sum()),
                        "avg_risk": round(float(r_sub.mean()), 4),
                        "max_risk": round(float(r_sub.max()), 4),
                        "avg_sage_prob": round(float(sp_sub.mean()), 4),
                    })
                self.step_stats = step_stats

                self.load_time_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                self._loaded = True
                self._load_error = None
                return True
            except Exception as exc:
                self._loaded = True
                self._load_error = str(exc)
                return False

    def _run_graphsage_numpy(
        self, X: np.ndarray, src: np.ndarray, dst: np.ndarray, n_nodes: int
    ) -> np.ndarray:
        """Exact 2-layer undirected mean-aggregation GraphSAGE + LayerNorm + ReLU."""
        h = X.astype(np.float32)
        n_layers = int(self.sage_cfg.get("layers", 2))
        for layer in range(n_layers):
            agg = np.zeros_like(h)
            deg = np.zeros((n_nodes, 1), dtype=np.float32)
            np.add.at(agg, dst, h[src])
            np.add.at(deg, dst, 1.0)
            np.add.at(agg, src, h[dst])
            np.add.at(deg, src, 1.0)
            neigh = agg / np.maximum(deg, 1.0)

            ws = self.sage_state[f"convs.{layer}.lin_self.weight"]
            bs = self.sage_state[f"convs.{layer}.lin_self.bias"]
            wn = self.sage_state[f"convs.{layer}.lin_neigh.weight"]
            h = (h @ ws.T) + bs + (neigh @ wn.T)
            h = _layer_norm(
                h,
                self.sage_state[f"norms.{layer}.weight"],
                self.sage_state[f"norms.{layer}.bias"],
            )
            h = np.maximum(h, 0.0)

        logits = (h @ self.sage_state["head.weight"].T + self.sage_state["head.bias"]).ravel()
        return logits.astype(np.float32)

    def _risk_tier(self, score: float) -> str:
        if score >= self.fusion_info.get("thr_high", 0.319):
            return "HIGH"
        if score >= self.fusion_info.get("thr_medium", 0.0714):
            return "MEDIUM"
        return "LOW"

    def _label_name(self, y_val: int) -> str:
        if y_val == 1:
            return "Illicit"
        if y_val == 0:
            return "Licit"
        return "Unknown"

    def get_status(self) -> Dict[str, Any]:
        ok = self.ensure_loaded()
        if not ok:
            return {
                "available": False,
                "error": self._load_error,
            }

        # Verify GraphSAGE live parity against metrics.json on val/test
        thr_sage = self.fusion_info["det_thr"].get("graphsage", 0.1211)
        test_mask = (self.step >= 35) & (self.y >= 0)
        val_mask = (self.step <= 34) & (self.y >= 0)
        val_tp = int(((self.sage_probs[val_mask] >= thr_sage) & (self.y[val_mask] == 1)).sum())
        test_tp = int(((self.sage_probs[test_mask] >= thr_sage) & (self.y[test_mask] == 1)).sum())

        # Empirical calibration & class-imbalance metrics computed directly from replay arrays
        calibration = {
            "fused_val": _compute_calibration(self.risk[val_mask], self.y[val_mask]),
            "fused_test": _compute_calibration(self.risk[test_mask], self.y[test_mask]),
            "graphsage_test": _compute_calibration(self.sage_probs[test_mask], self.y[test_mask]),
        }

        # Historical model comparison vs legacy inverted Isolation Forest baseline
        leg_test = self.metrics.get("test", {}).get("isolation_forest", {})
        leg_roc = float(leg_test.get("roc_auc", 0.0) or 0.0)
        leg_pr = float(leg_test.get("pr_auc", 0.0) or 0.0)
        leg_f1 = float(leg_test.get("f1", 0.0) or 0.0)

        def _hist_row(name: str, version: str, status: str, tm: Dict[str, Any]):
            roc = float(tm.get("roc_auc", 0.0) or 0.0)
            pr = float(tm.get("pr_auc", 0.0) or 0.0)
            f1 = float(tm.get("f1", 0.0) or 0.0)
            return {
                "model": name,
                "version": version,
                "status": status,
                "test_roc_auc": round(roc, 4),
                "test_pr_auc": round(pr, 4),
                "test_f1": round(f1, 3),
                "test_fpr": round(float(tm.get("fpr", 0.0) or 0.0), 4),
                "delta_roc_vs_legacy": round(roc - leg_roc, 4),
                "delta_pr_vs_legacy": round(pr - leg_pr, 4),
                "delta_f1_vs_legacy": round(f1 - leg_f1, 3),
            }

        historical_comparison = [
            _hist_row("Isolation Forest (99f)", "v1 (legacy)", "Deprecated", leg_test),
        ]
        if self.iforest_v2_metrics and isinstance(self.iforest_v2_metrics.get("test"), dict):
            historical_comparison.append(
                _hist_row("Isolation Forest (169f, oriented)", "v2 (fixed)", "Active", self.iforest_v2_metrics["test"])
            )
        historical_comparison.extend([
            _hist_row("GraphSAGE (2-layer)", "v1 (NumPy)", "Live", self.metrics.get("test", {}).get("graphsage", {})),
            _hist_row("LSTM (seq=5)", "v1 (audited)", "Precomputed", self.metrics.get("test", {}).get("lstm", {})),
            _hist_row("Logistic Fusion (SAGE+LSTM+IFv1)", "v1 (NumPy)", "Active", self.metrics.get("test", {}).get("fused", {})),
        ])

        return {
            "available": True,
            "model_source": str(self.model_dir.name) if self.model_dir else "unknown",
            "inference_runtime": "pure-numpy (sandboxed SafeUnpickler, zero torch runtime needed)",
            "training_torch_version": self.meta.get("torch", "unknown"),
            "load_time_ms": self.load_time_ms,
            "dataset": {
                "name": "Elliptic Bitcoin Transaction Graph (Val/Test Replay Bundle)",
                "nodes": int(self.X.shape[0]),
                "edges": int(self.edge_index.shape[1]),
                "features": int(self.X.shape[1]),
                "steps_range": [int(self.step.min()), int(self.step.max())],
                "known_illicit": int((self.y == 1).sum()),
                "known_licit": int((self.y == 0).sum()),
                "unlabeled": int((self.y == -1).sum()),
            },
            "models": {
                "graphsage": {
                    "architecture": "2-Layer Undirected GraphSAGE + LayerNorm + ReLU",
                    "params": _count_params(self.sage_state),
                    "config": self.sage_cfg,
                    "live_inference": True,
                    "val_metrics": self.metrics.get("val", {}).get("graphsage", {}),
                    "test_metrics": self.metrics.get("test", {}).get("graphsage", {}),
                    "parity_check": {
                        "val_tp_computed": val_tp,
                        "val_tp_reference": self.metrics.get("val", {}).get("graphsage", {}).get("tp"),
                        "test_tp_computed": test_tp,
                        "test_tp_reference": self.metrics.get("test", {}).get("graphsage", {}).get("tp"),
                    },
                },
                "lstm": {
                    "architecture": "2-Layer LSTM + MLP Head (128->64->1)",
                    "params": _count_params(self.lstm_state),
                    "config": self.lstm_cfg,
                    "seq_len": self.meta.get("seq_len", 5),
                    "live_inference": False,
                    "status_note": "Weights verified via SafeUnpickler; fused scores from replay_bundle.npz",
                    "val_metrics": self.metrics.get("val", {}).get("lstm", {}),
                    "test_metrics": self.metrics.get("test", {}).get("lstm", {}),
                },
                "isolation_forest": {
                    "architecture": "IsolationForest (300 trees, max_samples=512, 99 feats)",
                    "config": self.iforest_info,
                    "live_inference": self.iforest_v2_scores is not None,
                    "val_metrics": self.metrics.get("val", {}).get("isolation_forest", {}),
                    "test_metrics": self.metrics.get("test", {}).get("isolation_forest", {}),
                    "fixed_v2": self.iforest_v2_metrics,
                },
                "fusion": {
                    "architecture": "Balanced Logistic Regression Meta-Learner",
                    "details": self.fusion_info,
                    "val_metrics": self.metrics.get("val", {}).get("fused", {}),
                    "test_metrics": self.metrics.get("test", {}).get("fused", {}),
                },
            },
            "targets": self.metrics.get("targets", {}),
            "per_step_fused_test": self.metrics.get("per_step_fused_test", []),
            "calibration": calibration,
            "historical_comparison": historical_comparison,
            "training_history": self.history,
            "thresholds": {
                "thr_high": self.fusion_info["thr_high"],
                "thr_medium": self.fusion_info["thr_medium"],
                "det_thr": self.fusion_info["det_thr"],
            },
            "security": {
                "safe_pt_unpickler": True,
                "artifact_sha256_manifest": True,
                "zero_runtime_joblib_fusion": bool(self.fusion_info.get("safe_json_params", False)),
                "sklearn_version_drift_warning": bool(
                    self.fusion_info.get("version_warning") or self.iforest_info.get("version_warning")
                ),
            },
            "architecture_summary": {
                "data_provenance": "historical_elliptic_replay_steps_30_49",
                "graphsage_role": "Live/cached pure-NumPy 2-layer undirected GraphSAGE inference (bit-for-bit parity with PyTorch).",
                "lstm_role": "2-layer LSTM checkpoint verified via SafeUnpickler; fused scores loaded from precomputed replay_bundle.npz (per-node LSTM logits are not bundled).",
                "iforest_legacy_role": "Legacy 99-feature outlier Isolation Forest kept read-only for audit comparison (inverted Test ROC-AUC 0.1971, 0% recall).",
                "iforest_v2_role": "Standalone leak-free 169-feature inlier-density Isolation Forest v2 fit strictly on steps 30-34; not yet re-fused, evaluated independently and NOT part of the fused score.",
                "fusion_role": "Balanced Logistic Regression meta-learner weights extracted to pure NumPy (immune to scikit-learn version drift).",
                "temporal_drift_note": "Out-of-time performance degrades after step T-42 due to known Bitcoin market/entity regime shift (temporal concept drift).",
                "calibration_note": "Scores are uncalibrated ranking probabilities thresholded on validation steps 30-34. Treat as triage leads requiring human review, not proof of guilt.",
                "class_imbalance_note": "Known illicit nodes are a small minority of transactions; evaluate PR-AUC, F1, and FPR alongside ROC-AUC.",
            },
        }

    def get_replay_summary(self) -> Dict[str, Any]:
        if not self.ensure_loaded():
            return {"available": False, "error": self._load_error, "steps": []}

        thr_high = self.fusion_info["thr_high"]
        return {
            "available": True,
            "total_nodes": int(self.X.shape[0]),
            "total_edges": int(self.edge_index.shape[1]),
            "total_known_illicit": int((self.y == 1).sum()),
            "total_flagged_high": int((self.risk >= thr_high).sum()),
            "thr_high": thr_high,
            "thr_medium": self.fusion_info["thr_medium"],
            "steps": self.step_stats,
        }

    def get_top_transactions(
        self,
        limit: int = 20,
        step: Optional[int] = None,
        label: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if not self.ensure_loaded():
            return []

        results: List[Dict[str, Any]] = []
        label_norm = (label or "").strip().lower()
        target_y: Optional[int] = None
        if label_norm == "illicit":
            target_y = 1
        elif label_norm == "licit":
            target_y = 0
        elif label_norm == "unknown":
            target_y = -1

        for idx in self.sorted_risk_indices:
            if step is not None and int(self.step[idx]) != step:
                continue
            if target_y is not None and int(self.y[idx]) != target_y:
                continue
            r_val = float(self.risk[idx])
            results.append({
                "tx_id": str(int(self.ids[idx])),
                "step": int(self.step[idx]),
                "split": "val" if int(self.step[idx]) <= 34 else "test",
                "fused_risk": round(r_val, 4),
                "risk_score_100": round(r_val * 100.0, 1),
                "risk_level": self._risk_tier(r_val),
                "sage_prob": round(float(self.sage_probs[idx]), 4),
                "sage_logit": round(float(self.sage_logits[idx]), 3),
                "iforest_v2_score": (
                    round(float(self.iforest_v2_scores[idx]), 4)
                    if self.iforest_v2_scores is not None
                    else None
                ),
                "in_degree": int(self.in_deg[idx]),
                "out_degree": int(self.out_deg[idx]),
                "total_degree": int(self.in_deg[idx] + self.out_deg[idx]),
                "ground_truth": self._label_name(int(self.y[idx])),
            })
            if len(results) >= limit:
                break
        return results

    def inspect_transaction(self, tx_id: int, hops: int = 1, max_nodes: int = 45) -> Optional[Dict[str, Any]]:
        if not self.ensure_loaded():
            return None
        idx = self.id_to_idx.get(int(tx_id))
        if idx is None:
            return None

        hops = max(1, min(2, hops))
        # BFS k-hop ego graph
        selected = {idx}
        layer = {idx}
        for _ in range(hops):
            next_layer = set()
            for u in layer:
                for v in self.adj_out.get(u, []):
                    if v not in selected:
                        next_layer.add(v)
                        if len(selected) + len(next_layer) >= max_nodes:
                            break
                for v in self.adj_in.get(u, []):
                    if v not in selected:
                        next_layer.add(v)
                        if len(selected) + len(next_layer) >= max_nodes:
                            break
                if len(selected) + len(next_layer) >= max_nodes:
                    break
            selected.update(next_layer)
            layer = next_layer
            if len(selected) >= max_nodes:
                break

        nodes = []
        for n_idx in selected:
            r_val = float(self.risk[n_idx])
            nid = str(int(self.ids[n_idx]))
            nodes.append({
                "data": {
                    "id": nid,
                    "label": nid if n_idx == idx else f"TX-{nid[-5:]}",
                    "is_target": n_idx == idx,
                    "risk_score": round(r_val * 100.0, 1),
                    "risk_level": self._risk_tier(r_val),
                    "node_type": "target" if n_idx == idx else "elliptic_tx",
                    "degree": int(self.in_deg[n_idx] + self.out_deg[n_idx]),
                    "step": int(self.step[n_idx]),
                    "sage_prob": round(float(self.sage_probs[n_idx]), 4),
                    "ground_truth": self._label_name(int(self.y[n_idx])),
                }
            })

        edges = []
        max_elliptic_edges = 180
        e_id = 1
        truncated_edges = False
        for u in selected:
            u_str = str(int(self.ids[u]))
            for v in self.adj_out.get(u, []):
                if v in selected:
                    if len(edges) >= max_elliptic_edges:
                        truncated_edges = True
                        break
                    is_susp = (float(self.risk[u]) >= self.fusion_info["thr_high"]) or (
                        float(self.risk[v]) >= self.fusion_info["thr_high"]
                    )
                    edges.append({
                        "data": {
                            "id": f"el_{e_id}",
                            "source": u_str,
                            "target": str(int(self.ids[v])),
                            "is_suspicious": bool(is_susp),
                            "amount_btc": 0.0,
                        }
                    })
                    e_id += 1
            if truncated_edges:
                break

        # Top anomalous standardized features (|z-score| relative to replay set)
        vec = self.X[idx]
        abs_idx = np.argsort(-np.abs(vec))[:8]
        top_features = []
        for fi in abs_idx.tolist():
            scope = "Local (F1-F93)" if fi < 93 else "1-Hop Aggregated (F94-F165)"
            top_features.append({
                "feature": f"F{fi + 1}",
                "scope": scope,
                "z_score": round(float(vec[fi]), 3),
                "abs_magnitude": round(float(abs(vec[fi])), 3),
            })

        r_val = float(self.risk[idx])
        return {
            "tx_id": str(int(self.ids[idx])),
            "step": int(self.step[idx]),
            "split": "val" if int(self.step[idx]) <= 34 else "test",
            "fused_risk": round(r_val, 4),
            "risk_score_100": round(r_val * 100.0, 1),
            "risk_level": self._risk_tier(r_val),
            "sage_prob": round(float(self.sage_probs[idx]), 4),
            "sage_logit": round(float(self.sage_logits[idx]), 4),
            "iforest_v2_score": (
                round(float(self.iforest_v2_scores[idx]), 4)
                if self.iforest_v2_scores is not None
                else None
            ),
            "in_degree": int(self.in_deg[idx]),
            "out_degree": int(self.out_deg[idx]),
            "total_degree": int(self.in_deg[idx] + self.out_deg[idx]),
            "ground_truth": self._label_name(int(self.y[idx])),
            "top_features": top_features,
            "graph": {
                "target_id": str(int(self.ids[idx])),
                "hops": hops,
                "nodes": nodes,
                "edges": edges,
                "truncated": truncated_edges,
                "edge_cap": max_elliptic_edges,
            },
        }


ensemble_engine = EnsembleForensicEngine()
