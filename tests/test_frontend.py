import unittest
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from frontend.components.ui_helpers import format_btc, format_risk_badge, format_alert_status
from frontend.components.sidebar import get_navigation
from frontend.components.navbar import render_navbar
from frontend.dashboard.cards import build_kpi_cards

class TestFrontendComponents(unittest.TestCase):
    def test_format_btc(self):
        self.assertEqual(format_btc(12.34567), "12.3457 BTC")

    def test_format_risk_badge(self):
        crit = format_risk_badge(92.0, "CRITICAL")
        self.assertEqual(crit["label"], "CRITICAL")
        high = format_risk_badge(87.0, "HIGH")
        self.assertEqual(high["label"], "CRITICAL")
        low = format_risk_badge(25.0, "LOW")
        self.assertEqual(low["label"], "LOW RISK")

    def test_navigation_count(self):
        nav = get_navigation()
        self.assertEqual(len(nav), 12)
        self.assertEqual(nav[0]["id"], "tab-dashboard")
        self.assertEqual(nav[11]["id"], "tab-evidence-report")

    def test_kpi_cards_builder(self):
        stats = {
            "total_transactions": 100000,
            "active_wallets": 20000,
            "high_risk_wallets": 50,
            "active_alerts": 10,
            "anomalies_detected": 15,
            "avg_risk_score": 40.0,
            "transactions_today": 5000
        }
        cards = build_kpi_cards(stats)
        self.assertEqual(len(cards), 7)

if __name__ == "__main__":
    unittest.main()
