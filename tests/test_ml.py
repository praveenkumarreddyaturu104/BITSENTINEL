import unittest
import sys
import numpy as np
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from ml.features import extract_wallet_features, get_feature_dict
from ml.isolation_forest import anomaly_detector
from ml.risk_engine import risk_engine
from ml.reason_codes import generate_reason_cards
from ml.xai import compute_feature_contributions

class TestMLEngine(unittest.TestCase):
    def setUp(self):
        self.sample_wallet = {
            "wallet_id": "W-TEST",
            "fan_out": 120,
            "degree": 250,
            "fan_in": 50,
            "outgoing_tx_count": 300,
            "total_sent_btc": 25.0,
            "avg_tx_value_btc": 0.08,
            "wallet_age_years": 1.5,
            "connected_entities": 110
        }

    def test_feature_extraction(self):
        vec = extract_wallet_features(self.sample_wallet)
        self.assertIsInstance(vec, np.ndarray)
        self.assertEqual(len(vec), 9)
        f_dict = get_feature_dict(self.sample_wallet)
        self.assertEqual(len(f_dict), 9)
        self.assertIn("fan_out", f_dict)

    def test_anomaly_scoring(self):
        vec = extract_wallet_features(self.sample_wallet)
        score = anomaly_detector.predict_anomaly_score(vec)
        self.assertGreaterEqual(score, 0.0)
        self.assertLessEqual(score, 1.0)

    def test_risk_calculation(self):
        score, level, comp = risk_engine.compute_risk(self.sample_wallet, 0.85)
        self.assertGreaterEqual(score, 0.0)
        self.assertLessEqual(score, 100.0)
        self.assertIn(level, ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.assertIn("ml_anomaly", comp)
        self.assertIn("graph_behavior", comp)

    def test_reason_codes(self):
        cards = generate_reason_cards(self.sample_wallet, 0.85)
        self.assertGreater(len(cards), 0)
        self.assertIn("title", cards[0])
        self.assertIn("evidence_count", cards[0])

    def test_xai_contributions(self):
        contribs = compute_feature_contributions(self.sample_wallet, 0.85)
        self.assertEqual(len(contribs), 5)
        total_pct = sum(c["percentage"] for c in contribs)
        self.assertAlmostEqual(total_pct, 100.0, delta=1.0)

if __name__ == "__main__":
    unittest.main()
