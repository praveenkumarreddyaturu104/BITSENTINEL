from typing import Dict, Any, Tuple
import numpy as np

class RiskEngine:
    def __init__(self):
        # Weight distribution specified in blueprint:
        # ML: 30%, Graph: 25%, Tx: 25%, Temporal: 20%
        self.w_ml = 0.30
        self.w_graph = 0.25
        self.w_tx = 0.25
        self.w_temp = 0.20

    def compute_risk(self, wallet: Dict[str, Any], anomaly_score: float) -> Tuple[float, str, Dict[str, float]]:
        """
        Calculates multi-dimensional composite risk score (0-100),
        categorical severity level, and sub-score composition.
        """
        # 1. ML component (0-100)
        ml_score = anomaly_score * 100.0

        # 2. Graph component (0-100)
        fan_out = float(wallet.get("fan_out", 0))
        degree = float(wallet.get("degree", 0))
        graph_ratio = fan_out / max(degree, 1)
        # High fan-out or massive degree increases graph risk
        graph_score = min(100.0, (graph_ratio * 50.0) + (fan_out / 2.0))

        # 3. Transaction component (0-100)
        total_sent = float(wallet.get("total_sent_btc", 0))
        outgoing_tx = float(wallet.get("outgoing_tx_count", 0))
        avg_val = float(wallet.get("avg_tx_value_btc", 0))
        tx_score = min(100.0, (outgoing_tx * 0.18) + (total_sent * 1.5) + (avg_val * 50.0))

        # 4. Temporal / Burst component (0-100)
        age = max(float(wallet.get("wallet_age_years", 1.0)), 0.1)
        burst_ratio = outgoing_tx / (age * 365.0)
        temp_score = min(100.0, burst_ratio * 150.0)

        # Composite score
        composite = (
            self.w_ml * ml_score +
            self.w_graph * graph_score +
            self.w_tx * tx_score +
            self.w_temp * temp_score
        )

        composite = float(np.clip(round(composite, 1), 5.0, 99.0))

        # Severity categorization
        if composite >= 85.0:
            level = "CRITICAL" if composite >= 90.0 else "HIGH"
        elif composite >= 70.0:
            level = "HIGH"
        elif composite >= 40.0:
            level = "MEDIUM"
        else:
            level = "LOW"

        composition = {
            "ml_anomaly": round(ml_score, 1),
            "graph_behavior": round(graph_score, 1),
            "transaction_behavior": round(tx_score, 1),
            "temporal_behavior": round(temp_score, 1)
        }

        return composite, level, composition

risk_engine = RiskEngine()
