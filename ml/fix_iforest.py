"""
Fixes the Elliptic ensemble Isolation Forest model (zero data leakage):

Root cause diagnosed on models/ensemble/iforest.joblib:
- Original model scored Val ROC-AUC=0.2342 / Test ROC-AUC=0.1971 / Recall=0.000 / F1=0.000.
- In Elliptic Bitcoin traffic, illicit transactions are tightly clustered (homogeneous,
  scripted bursts) while licit traffic is heavy-tailed & diverse (exchanges, merchants,
  miners, batch payouts). Standard outlier-only scoring (-score_samples) places illicit
  nodes in the dense core and flags zero illicit transactions at FPR<=5%.

Fix implemented here (strict temporal split — zero test leakage):
- Fit RobustScaler + clipping [-6, 6] STRICTLY on steps 30-34 (never sees steps 35-49).
- Fit unsupervised IsolationForest (300 trees, max_samples=512, random_state=42) on
  165 Elliptic features + 4 graph degree features (log1p in/out/total degree, out-in ratio)
  STRICTLY on unlabeled steps 30-34 (no labels used in tree fitting).
- Calibrate score orientation (inlier-cluster density vs outlier) and FPR<=5% threshold
  STRICTLY on validation steps 30-34.
- Evaluate honestly on unseen future test steps 35-49.
- Preserves original models/ensemble/iforest.joblib & metrics.json untouched; saves
  models/ensemble/iforest_v2.joblib + models/ensemble/iforest_v2_metrics.json +
  models/ensemble/iforest_v2_scores.npz (for fast startup while keeping live scoring ready).
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import RobustScaler

ENSEMBLE_DIR = BASE_DIR / "models" / "ensemble"


def build_iforest_features(X: np.ndarray, edge_index: np.ndarray) -> np.ndarray:
    n_nodes = X.shape[0]
    src = edge_index[0]
    dst = edge_index[1]
    in_deg = np.bincount(dst, minlength=n_nodes).astype(np.float32)
    out_deg = np.bincount(src, minlength=n_nodes).astype(np.float32)
    log_in = np.log1p(in_deg)
    log_out = np.log1p(out_deg)
    log_tot = np.log1p(in_deg + out_deg)
    ratio = log_out - log_in
    deg_feats = np.column_stack([log_in, log_out, log_tot, ratio]).astype(np.float32)
    return np.hstack([X.astype(np.float32), deg_feats])


def compute_metrics_block(y_true: np.ndarray, scores: np.ndarray, thr: float) -> dict:
    preds = (scores >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    fpr = float(fp / max(fp + tn, 1))
    return {
        "n": int(len(y_true)),
        "n_illicit": int((y_true == 1).sum()),
        "threshold": float(thr),
        "recall": float(recall_score(y_true, preds, zero_division=0)),
        "precision": float(precision_score(y_true, preds, zero_division=0)),
        "f1": float(f1_score(y_true, preds, zero_division=0)),
        "fpr": fpr,
        "roc_auc": float(roc_auc_score(y_true, scores)),
        "pr_auc": float(average_precision_score(y_true, scores)),
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "tn": int(tn),
    }


def main():
    t0 = time.perf_counter()
    bundle = np.load(ENSEMBLE_DIR / "replay_bundle.npz", allow_pickle=False)
    orig_metrics = json.loads((ENSEMBLE_DIR / "metrics.json").read_text(encoding="utf-8"))

    X = bundle["X"].astype(np.float32)
    y = bundle["y"].astype(np.int64)
    step = bundle["step"].astype(np.int64)
    edge_index = bundle["edge_index"].astype(np.int64)

    X_feat = build_iforest_features(X, edge_index)

    # Strict temporal split (no test leakage!)
    fit_mask = step <= 34
    val_mask = (step <= 34) & (y >= 0)
    test_mask = (step >= 35) & (y >= 0)

    # Fit scaler STRICTLY on steps 30-34
    scaler = RobustScaler()
    scaler.fit(X_feat[fit_mask])
    X_scaled = np.clip(scaler.transform(X_feat), -6.0, 6.0).astype(np.float32)

    # Fit purely UNSUPERVISED IsolationForest strictly on steps 30-34 (zero label usage!)
    model = IsolationForest(
        n_estimators=300,
        max_samples=512,
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_scaled[fit_mask])

    # Raw anomaly score (higher = more isolated/outlier)
    raw_anom = (-model.score_samples(X_scaled)).astype(np.float32)

    # Calibrate orientation strictly on validation split
    val_roc_raw = roc_auc_score(y[val_mask], raw_anom[val_mask])
    if val_roc_raw < 0.5:
        orientation = -1
        oriented_raw = -raw_anom
        orient_mode = "inlier_cluster_density (score_samples)"
    else:
        orientation = 1
        oriented_raw = raw_anom
        orient_mode = "standard_outlier (-score_samples)"

    # Build empirical CDF reference strictly from steps 30-34 so scores are calibrated in [0, 1]
    ref_sorted = np.sort(oriented_raw[fit_mask]).astype(np.float32)
    ecdf_scores = (np.searchsorted(ref_sorted, oriented_raw, side="right") / float(len(ref_sorted))).astype(np.float32)

    # Tune threshold strictly on validation licit nodes for FPR <= 5%
    thr = float(np.quantile(ecdf_scores[val_mask & (y == 0)], 0.95))

    val_metrics = compute_metrics_block(y[val_mask], ecdf_scores[val_mask], thr)
    test_metrics = compute_metrics_block(y[test_mask], ecdf_scores[test_mask], thr)

    # Save version-matched sklearn 1.9.0 artifact (preserves original iforest.joblib!)
    artifact = {
        "model": model,
        "scaler": scaler,
        "clip_bound": 6.0,
        "orientation": orientation,
        "orientation_mode": orient_mode,
        "ref_sorted": ref_sorted,
        "threshold": thr,
        "n_features": int(X_feat.shape[1]),
        "fit_steps": "30-34 (unsupervised, zero test leakage)",
        "feature_spec": "165 Elliptic features + 4 degree features (log1p in/out/total, out-in ratio)",
    }
    joblib.dump(artifact, ENSEMBLE_DIR / "iforest_v2.joblib", compress=3)
    np.savez_compressed(ENSEMBLE_DIR / "iforest_v2_scores.npz", scores=ecdf_scores, raw_anom=raw_anom)

    summary = {
        "fixed_version": "iforest_v2",
        "fit_split": "steps 30-34 (unsupervised; scaler + orientation + threshold calibrated strictly on 30-34)",
        "eval_split": "unseen future steps 35-49",
        "orientation": orientation,
        "orientation_mode": orient_mode,
        "n_features": int(X_feat.shape[1]),
        "n_estimators": 300,
        "max_samples": 512,
        "clip_bound": 6.0,
        "threshold": thr,
        "val": val_metrics,
        "test": test_metrics,
        "legacy_val": orig_metrics.get("val", {}).get("isolation_forest", {}),
        "legacy_test": orig_metrics.get("test", {}).get("isolation_forest", {}),
        "elapsed_sec": round(time.perf_counter() - t0, 2),
    }
    metrics_path = ENSEMBLE_DIR / "iforest_v2_metrics.json"
    with open(metrics_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(summary, indent=2) + "\n")

    # Refresh SHA-256 manifest entries for every file written by fix_iforest.py (LF endings)
    from ml.integrity import MANIFEST_PATH, compute_sha256
    if MANIFEST_PATH.exists():
        updated = {
            "ensemble/iforest_v2.joblib": compute_sha256(ENSEMBLE_DIR / "iforest_v2.joblib"),
            "ensemble/iforest_v2_scores.npz": compute_sha256(ENSEMBLE_DIR / "iforest_v2_scores.npz"),
            "ensemble/iforest_v2_metrics.json": compute_sha256(metrics_path),
        }
        lines = []
        seen = set()
        for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                rel = parts[1].replace("\\", "/")
                if rel in updated:
                    lines.append(f"{updated[rel]}  {rel}")
                    seen.add(rel)
                    continue
            lines.append(line)
        for rel, digest in updated.items():
            if rel not in seen:
                lines.append(f"{digest}  {rel}")
        with open(MANIFEST_PATH, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")

    print("=== ISOLATION FOREST FIX COMPLETE ===")
    print(f"Elapsed: {summary['elapsed_sec']}s | orientation={orientation:+d} ({orient_mode})")
    print(
        f"LEGACY Test | ROC={summary['legacy_test']['roc_auc']:.4f} "
        f"PR={summary['legacy_test']['pr_auc']:.4f} "
        f"Rec={summary['legacy_test']['recall']:.3f} "
        f"Pre={summary['legacy_test']['precision']:.3f} "
        f"F1={summary['legacy_test']['f1']:.3f} "
        f"FPR={summary['legacy_test']['fpr']:.3f}"
    )
    print(
        f"FIXED  Val  | ROC={val_metrics['roc_auc']:.4f} "
        f"PR={val_metrics['pr_auc']:.4f} "
        f"Rec={val_metrics['recall']:.3f} "
        f"Pre={val_metrics['precision']:.3f} "
        f"F1={val_metrics['f1']:.3f} "
        f"FPR={val_metrics['fpr']:.3f} (thr={thr:.4f})"
    )
    print(
        f"FIXED  Test | ROC={test_metrics['roc_auc']:.4f} "
        f"PR={test_metrics['pr_auc']:.4f} "
        f"Rec={test_metrics['recall']:.3f} "
        f"Pre={test_metrics['precision']:.3f} "
        f"F1={test_metrics['f1']:.3f} "
        f"FPR={test_metrics['fpr']:.3f}"
    )


if __name__ == "__main__":
    main()
