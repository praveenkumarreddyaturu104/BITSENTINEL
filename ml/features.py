import numpy as np
import pandas as pd
from typing import Dict, Any, List

FEATURE_NAMES = [
    "fan_out",
    "degree",
    "fan_in",
    "burst_freq",
    "outgoing_tx_count",
    "total_sent_btc",
    "avg_tx_value_btc",
    "wallet_age_years",
    "velocity_score"
]

def extract_wallet_features(wallet_row: Dict[str, Any]) -> np.ndarray:
    """
    Extracts numerical feature vector for Isolation Forest anomaly detection.
    """
    f_out = float(wallet_row.get("fan_out", 0))
    degree = float(wallet_row.get("degree", 0))
    f_in = float(wallet_row.get("fan_in", 0))
    out_tx = float(wallet_row.get("outgoing_tx_count", 0))
    total_sent = float(wallet_row.get("total_sent_btc", 0))
    avg_val = float(wallet_row.get("avg_tx_value_btc", 0))
    age = float(wallet_row.get("wallet_age_years", 1.0))
    
    # Derived burst and velocity features
    burst_freq = (out_tx / (age * 365.0)) * 10.0
    velocity_score = total_sent / max(age, 0.1)

    return np.array([
        f_out,
        degree,
        f_in,
        burst_freq,
        out_tx,
        total_sent,
        avg_val,
        age,
        velocity_score
    ], dtype=float)

def get_feature_dict(wallet_row: Dict[str, Any]) -> Dict[str, float]:
    vec = extract_wallet_features(wallet_row)
    return {name: float(val) for name, val in zip(FEATURE_NAMES, vec)}
