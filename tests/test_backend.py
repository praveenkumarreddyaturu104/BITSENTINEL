import unittest
import sys
from pathlib import Path

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from fastapi.testclient import TestClient
from backend.main import app

class TestBackendAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_health(self):
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "healthy")
        self.assertIn("BitSentinel", data["service"])
        self.assertNotIn("problem_statement", data)
        self.assertNotIn("team", data)

    def test_global_stats(self):
        res = self.client.get("/api/v1/stats")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("total_transactions", data)
        self.assertIn("risk_distribution", data)

    def test_wallets_list(self):
        res = self.client.get("/api/v1/wallets?limit=10")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertGreater(len(data), 0)

    def test_golden_case_wallet(self):
        res = self.client.get("/api/v1/wallet/W-1042")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["wallet_id"], "W-1042")
        self.assertEqual(data["risk_score"], 87.0)
        self.assertEqual(data["risk_level"], "HIGH")
        self.assertEqual(data["outgoing_tx_count"], 391)

    def test_wallet_graph(self):
        res = self.client.get("/api/v1/wallet/W-1042/graph?hops=1")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("nodes", data)
        self.assertIn("edges", data)
        self.assertGreater(len(data["nodes"]), 0)

    def test_suspicious_path(self):
        res = self.client.get("/api/v1/suspicious-path/W-1042")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["target_id"], "W-1042")
        self.assertIn("W-873", data["path"])
        self.assertEqual(data["total_amount_btc"], 12.45)

    def test_evidence_report(self):
        res = self.client.get("/api/v1/report/W-1042")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["target_id"], "W-1042")
        self.assertIn("evidence_summary", data)
        self.assertIn("categories", data)

if __name__ == "__main__":
    unittest.main()
