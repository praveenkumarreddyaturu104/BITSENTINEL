import sys
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from fastapi.testclient import TestClient

from backend.main import app
from backend.services.mempool_service import mempool_service
from ml.ensemble_engine import ensemble_engine


class TestSecurityAndEnsemble(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_security_headers_present(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        csp = res.headers.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("'unsafe-eval'", csp)
        self.assertNotIn("'unsafe-inline' https:", csp)
        self.assertIn("frame-ancestors 'none'", csp)

    def test_no_inline_event_handlers_in_html(self):
        html = self.client.get("/").text.lower()
        for bad in ["onclick=", "onchange=", "onkeypress=", "onerror=", "onload="]:
            self.assertNotIn(bad, html, f"Forbidden inline handler found: {bad}")
        self.assertNotIn("cdn.jsdelivr.net", html)
        self.assertNotIn("cdnjs.cloudflare.com", html)

    def test_api_cache_control_no_store(self):
        res = self.client.get("/api/v1/stats")
        self.assertEqual(res.status_code, 200)
        self.assertIn("no-store", res.headers.get("Cache-Control", ""))
        html_res = self.client.get("/")
        self.assertIn("no-store", html_res.headers.get("Cache-Control", ""))
        self.assertIn("/static/css/style.css?v=", html_res.text)
        self.assertIn("/static/js/app.js?v=", html_res.text)
        self.assertNotIn("__ASSET_V__", html_res.text)

    def test_cors_blocks_untrusted_origin(self):
        res = self.client.get("/api/v1/stats", headers={"Origin": "https://evil.example"})
        self.assertEqual(res.status_code, 200)
        self.assertIsNone(res.headers.get("access-control-allow-origin"))

    def test_wallet_id_validation_rejects_xss(self):
        res = self.client.get("/api/v1/wallet/<script>alert(1)</script>")
        self.assertIn(res.status_code, (404, 422))
        res2 = self.client.get("/api/v1/wallet/W-1042;DROP%20TABLE")
        self.assertEqual(res2.status_code, 422)

    def test_alert_status_allowlist_and_404(self):
        bad_status = self.client.patch("/api/v1/alerts/A-1042", json={"status": "HackedStatus"})
        self.assertEqual(bad_status.status_code, 422)
        missing = self.client.patch("/api/v1/alerts/A-DOES-NOT-EXIST", json={"status": "Resolved"})
        self.assertEqual(missing.status_code, 404)

    def test_mempool_ssrf_and_validation(self):
        bad_tx = self.client.get("/api/v1/mempool/tx/not-a-real-txid")
        self.assertIn(bad_tx.status_code, (400, 422))
        bad_addr = self.client.get("/api/v1/mempool/address/http://169.254.169.254/latest")
        self.assertIn(bad_addr.status_code, (400, 404, 422))
        with self.assertRaises(ValueError):
            mempool_service._safe_http_get("http://169.254.169.254", "/latest/meta-data", 2.0)

    def test_ensemble_status_and_graphsage_parity(self):
        res = self.client.get("/api/v1/model/status")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["available"])
        self.assertTrue(data["security"]["safe_pt_unpickler"])
        parity = data["models"]["graphsage"]["parity_check"]
        self.assertEqual(parity["val_tp_computed"], parity["val_tp_reference"])
        self.assertEqual(parity["test_tp_computed"], parity["test_tp_reference"])

    def test_ensemble_top_and_inspect(self):
        top = self.client.get("/api/v1/model/replay/top?limit=5&label=illicit")
        self.assertEqual(top.status_code, 200)
        items = top.json()["items"]
        self.assertEqual(len(items), 5)
        txid = items[0]["tx_id"]
        insp = self.client.get(f"/api/v1/model/replay/tx/{txid}?hops=1")
        self.assertEqual(insp.status_code, 200)
        body = insp.json()
        self.assertEqual(body["tx_id"], txid)
        self.assertGreater(len(body["graph"]["nodes"]), 0)
        self.assertGreater(len(body["top_features"]), 0)

    def test_report_dynamic_for_other_wallet(self):
        res = self.client.get("/api/v1/report/W-981")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["target_id"], "W-981")
        # Should reflect W-981's actual totals (95 + 240 = 335), not hardcoded W-1042 (391)
        self.assertEqual(data["evidence_summary"]["transactions_reviewed"], 335)

    def test_iforest_v2_fixed_metrics_and_wallet_monotonicity(self):
        st = self.client.get("/api/v1/model/status").json()
        fixed = st["models"]["isolation_forest"]["fixed_v2"]
        self.assertIsNotNone(fixed)
        # Fixed leak-free IForest must dramatically outperform legacy inverted 0.1971 ROC-AUC / 0.0 F1
        self.assertGreater(fixed["test"]["roc_auc"], 0.80)
        self.assertGreater(fixed["test"]["pr_auc"], 0.30)
        self.assertGreater(fixed["test"]["recall"], 0.20)
        self.assertGreater(fixed["test"]["f1"], 0.25)
        self.assertLess(fixed["test"]["fpr"], 0.05)

        # Quiet wallets must not score more anomalous than bursty high-risk wallets
        from ml.features import extract_wallet_features
        from ml.isolation_forest import anomaly_detector
        from backend.services.database import get_db_connection
        conn = get_db_connection()
        try:
            def _score(wid):
                r = dict(conn.execute("SELECT * FROM wallets WHERE wallet_id = ?", (wid,)).fetchone())
                return anomaly_detector.predict_anomaly_score(extract_wallet_features(r))
            self.assertGreater(_score("W-1042"), _score("W-981"))
            self.assertGreater(_score("W-981"), _score("W-521"))
            self.assertGreater(_score("W-521"), _score("W-105"))
        finally:
            conn.close()

    def test_aai_rename_and_24h_headers_in_ui(self):
        import re
        html = self.client.get("/").text
        self.assertNotIn("Elliptic AI Lab", html)
        self.assertIn(">AAI<", html)
        self.assertIn("Date &amp; Time (24h)", html)

        # Verify Mempool recent tx scoring emits strict 24h YYYY-MM-DD HH:MM:SS timestamp
        scored = mempool_service._score_live_recent_tx({"txid": "a" * 64, "fee": 500, "vsize": 200, "value": 100000})
        self.assertRegex(scored["timestamp_24h"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

    def test_rbac_only_ml_and_xml_engineers_can_update_model(self):
        import re
        from backend.services.auth_service import DEMO_CREDS_PATH
        from backend.config import ENSEMBLE_DIR

        # 1. Unauthenticated requests must be rejected (401)
        r_unauth_thr = self.client.post("/api/v1/model/thresholds", json={"thr_medium": 0.08, "thr_high": 0.35})
        self.assertEqual(r_unauth_thr.status_code, 401)
        r_unauth_ret = self.client.post("/api/v1/model/retrain-iforest")
        self.assertEqual(r_unauth_ret.status_code, 401)

        # Parse generated local bootstrap credentials
        creds = {}
        for line in DEMO_CREDS_PATH.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^(\w+)\s*\|\s*role=(\w+)\s*\|\s*password=(.+)$", line.strip())
            if m:
                creds[m.group(1)] = m.group(3).strip()

        # 2. Analyst can sign in, but cannot update model (403)
        an_login = self.client.post("/api/v1/auth/login", json={"username": "analyst_demo", "password": creds["analyst_demo"]})
        self.assertEqual(an_login.status_code, 200)
        self.assertFalse(an_login.json()["can_update_model"])
        an_tok = an_login.json()["token"]
        r_forbid = self.client.post(
            "/api/v1/model/thresholds",
            json={"thr_medium": 0.1, "thr_high": 0.4},
            headers={"Authorization": f"Bearer {an_tok}"},
        )
        self.assertEqual(r_forbid.status_code, 403)
        self.client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {an_tok}"})

        # 3. ML and XML engineers ARE authorized (200)
        ov_path = ENSEMBLE_DIR / "threshold_overrides.json"
        had_ov = ov_path.exists()
        prev_ov = ov_path.read_text(encoding="utf-8") if had_ov else None
        prev_med = ensemble_engine.fusion_info.get("thr_medium")
        prev_high = ensemble_engine.fusion_info.get("thr_high")
        try:
            for user in ("ml_lead", "xml_lead"):
                lg = self.client.post("/api/v1/auth/login", json={"username": user, "password": creds[user]})
                self.assertEqual(lg.status_code, 200)
                self.assertTrue(lg.json()["can_update_model"])
                tok = lg.json()["token"]
                upd = self.client.post(
                    "/api/v1/model/thresholds",
                    json={"thr_medium": 0.08, "thr_high": 0.33},
                    headers={"Authorization": f"Bearer {tok}"},
                )
                self.assertEqual(upd.status_code, 200)
                self.assertTrue(upd.json()["updated"])
                self.client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {tok}"})
        finally:
            if had_ov and prev_ov is not None:
                ov_path.write_text(prev_ov, encoding="utf-8")
            elif ov_path.exists():
                ov_path.unlink()
            if prev_med is not None:
                ensemble_engine.fusion_info["thr_medium"] = prev_med
            if prev_high is not None:
                ensemble_engine.fusion_info["thr_high"] = prev_high

        # 4. Audit log emits 24h timestamps and captures denials + approvals
        audit = self.client.get("/api/v1/model/audit-log?limit=20").json()["items"]
        self.assertGreater(len(audit), 0)
        self.assertRegex(audit[0]["timestamp_24h"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")


if __name__ == "__main__":
    unittest.main()
