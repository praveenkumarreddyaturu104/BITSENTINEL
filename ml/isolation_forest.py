import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import pickle
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from backend.config import MODEL_PATH, SCALER_PATH
from ml.integrity import verify_artifact_sha256

# Feature indices matching ml/features.py FEATURE_NAMES:
# 0: fan_out, 1: degree, 2: fan_in, 3: burst_freq, 4: outgoing_tx_count,
# 5: total_sent_btc, 6: avg_tx_value_btc, 7: wallet_age_years, 8: velocity_score
HIGH_RISK_POSITIVE_IDX = (0, 1, 3, 4, 5, 8)


class AnomalyDetector:
    def __init__(self):
        self.model = None
        self.scaler = None
        self._load_or_init()

    def _load_or_init(self):
        if MODEL_PATH.exists() and SCALER_PATH.exists():
            try:
                # Verify SHA-256 checksums before unpickling (SEC-C01)
                verify_artifact_sha256(MODEL_PATH)
                verify_artifact_sha256(SCALER_PATH)
                with open(MODEL_PATH, "rb") as f:
                    self.model = pickle.load(f)
                with open(SCALER_PATH, "rb") as f:
                    self.scaler = pickle.load(f)
                return
            except Exception as e:
                print(f"Error loading saved model (integrity/format check failed): {e}. Using safe deterministic baseline...")

        # Deterministic baseline fallback if artifacts are absent
        rng = np.random.default_rng(42)
        self.model = IsolationForest(
            n_estimators=200, contamination="auto", random_state=42
        )
        self.scaler = RobustScaler()
        X_dummy = rng.exponential(scale=1.5, size=(200, 9))
        self.scaler.fit(X_dummy)
        self.model.fit(self.scaler.transform(X_dummy))

    def predict_anomaly_score(self, feature_vec: np.ndarray) -> float:
        """
        Returns a calibrated, direction-aware anomaly score in [0.05, 0.99].
        Higher score = more anomalous HIGH-activity / burst / dispersion behavior.

        Fix for classic two-tailed Isolation Forest bias:
        Naive -decision_function isolates very quiet/dormant wallets on the LOW tail
        (e.g., W-105 with 8 txs scored higher than W-521 with 49 txs). We apply a
        smooth activity-elevation factor based on how many risk-bearing features
        exceed the RobustScaler baseline median (center_).
        """
        X = np.asarray(feature_vec, dtype=float).reshape(1, -1)
        X_scaled = np.clip(self.scaler.transform(X), -6.0, 6.0)
        # score_samples is higher for dense inliers, lower (more negative) for outliers
        raw_df = float(self.model.decision_function(X_scaled)[0])
        base_anom = 1.0 / (1.0 + np.exp(raw_df * 8.0))

        # Check excess above baseline median across high-activity AML indicators
        excess = [float(X_scaled[0, i]) for i in HIGH_RISK_POSITIVE_IDX if i < X_scaled.shape[1]]
        mean_pos_excess = float(np.mean([max(0.0, v) for v in excess])) if excess else 0.0
        # Smooth damper in [0.22, 1.0]: keeps high-burst wallets untouched while suppressing quiet-wallet false alarms
        if mean_pos_excess <= 0.15:
            activity_factor = 0.22 + (mean_pos_excess / 0.15) * 0.43
        else:
            activity_factor = min(1.0, 0.65 + 0.35 * np.tanh((mean_pos_excess - 0.15) * 1.2))

        score = base_anom * activity_factor
        return float(np.clip(round(score, 2), 0.05, 0.99))


anomaly_detector = AnomalyDetector()
