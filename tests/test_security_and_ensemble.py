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
        # Unauthenticated alert updates MUST be blocked with 401 (even valid statuses)
        unauth = self.client.patch("/api/v1/alerts/A-1042", json={"status": "Investigating"})
        self.assertEqual(unauth.status_code, 401)
        # Schema validation runs before handler auth check or rejects invalid status
        bad_status = self.client.patch("/api/v1/alerts/A-1042", json={"status": "HackedStatus"})
        self.assertEqual(bad_status.status_code, 422)

        # Sign in as analyst to verify authenticated 404 & feedback flow
        import re
        from backend.services.auth_service import DEMO_CREDS_PATH
        creds = {}
        for line in DEMO_CREDS_PATH.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^(\w+)\s*\|\s*role=(\w+)\s*\|\s*password=(.+)$", line.strip())
            if m:
                creds[m.group(1)] = m.group(3).strip()

        lg = self.client.post("/api/v1/auth/login", json={"username": "analyst_demo", "password": creds["analyst_demo"]})
        self.assertEqual(lg.status_code, 200)
        tok = lg.json()["token"]
        headers = {"Authorization": f"Bearer {tok}"}
        try:
            missing = self.client.patch("/api/v1/alerts/A-DOES-NOT-EXIST", json={"status": "Resolved"}, headers=headers)
            self.assertEqual(missing.status_code, 404)

            fb_unauth = TestClient(app).post("/api/v1/alerts/A-1042/feedback", json={"feedback": "false_positive", "note": "test"})
            self.assertEqual(fb_unauth.status_code, 401)

            fb_ok = self.client.post(
                "/api/v1/alerts/A-1042/feedback",
                json={"feedback": "needs_investigation", "note": "Verified fan-out burst"},
                headers=headers,
            )
            self.assertEqual(fb_ok.status_code, 200)
            self.assertEqual(fb_ok.json()["feedback"], "needs_investigation")
            # Restore default pending feedback
            self.client.post("/api/v1/alerts/A-1042/feedback", json={"feedback": "pending", "note": ""}, headers=headers)
        finally:
            self.client.post("/api/v1/auth/logout", headers=headers)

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

        # Verify Mempool recent tx scoring emits strict 24h YYYY-MM-DD HH:MM:SS UTC timestamp (SEC-F05)
        scored = mempool_service._score_live_recent_tx({"txid": "a" * 64, "fee": 500, "vsize": 200, "value": 100000})
        self.assertRegex(scored["timestamp_24h"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$")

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

        # 4. Audit log requires authentication (401 unauth), returns 24h records when signed in
        unauth_audit = self.client.get("/api/v1/model/audit-log?limit=20")
        self.assertEqual(unauth_audit.status_code, 401)

        an_lg = self.client.post("/api/v1/auth/login", json={"username": "analyst_demo", "password": creds["analyst_demo"]})
        self.assertEqual(an_lg.status_code, 200)
        an_hdr = {"Authorization": f"Bearer {an_lg.json()['token']}"}
        try:
            audit_res = self.client.get("/api/v1/model/audit-log?limit=20", headers=an_hdr)
            self.assertEqual(audit_res.status_code, 200)
            audit = audit_res.json()["items"]
            self.assertGreater(len(audit), 0)
            self.assertRegex(audit[0]["timestamp_24h"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        finally:
            self.client.post("/api/v1/auth/logout", headers=an_hdr)

    def test_no_credential_file_or_env_hints_in_public_html(self):
        html = self.client.get("/").text
        for leaked in ("demo_credentials.local.txt", "AAI_ML_PASSWORD", "AAI_XML_PASSWORD", "AAI_ANALYST_PASSWORD", "AAI_ADMIN_PASSWORD"):
            self.assertNotIn(leaked, html, f"Public HTML leaked internal credential hint: {leaked}")
        self.assertIn("Live Mainnet", html)
        self.assertIn("Demo Baseline", html)
        self.assertIn("Historical Replay", html)
        self.assertIn("/static/favicon.svg", html)

    def test_favicon_and_hsts_on_https_proxy(self):
        fav = self.client.get("/favicon.ico")
        self.assertEqual(fav.status_code, 200)
        svg = self.client.get("/static/favicon.svg")
        self.assertEqual(svg.status_code, 200)
        r_https = self.client.get("/health", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(r_https.status_code, 200)
        self.assertIn("max-age=31536000", r_https.headers.get("Strict-Transport-Security", ""))
        self.assertEqual(self.client.head("/").status_code, 200)
        self.assertEqual(self.client.head("/health").status_code, 200)

    def test_report_provenance_and_architecture_summary(self):
        rep = self.client.get("/api/v1/report/W-1042").json()
        self.assertEqual(rep["data_provenance"], "synthetic_demo_case")
        self.assertEqual(rep["schema_version"], "2.3.0")
        self.assertRegex(rep["exported_at_24h"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertIn("synthetic demo", rep["disclaimer"].lower())

        st = self.client.get("/api/v1/model/status").json()
        arch = st["architecture_summary"]
        self.assertEqual(arch["data_provenance"], "historical_elliptic_replay_steps_30_49")
        self.assertIn("T-42", arch["temporal_drift_note"])
        self.assertIn("not yet re-fused", arch["iforest_v2_role"])

        # Calibration metrics & historical comparison vs legacy IForest v1
        cal = st["calibration"]
        self.assertIn("fused_test", cal)
        self.assertGreaterEqual(cal["fused_test"]["brier"], 0.0)
        self.assertLessEqual(cal["fused_test"]["brier"], 1.0)
        self.assertGreaterEqual(cal["fused_test"]["ece"], 0.0)
        self.assertGreater(len(cal["fused_test"]["bins"]), 0)

        hist = st["historical_comparison"]
        self.assertGreaterEqual(len(hist), 4)
        self.assertEqual(hist[0]["version"], "v1 (legacy)")
        ifv2_rows = [r for r in hist if r["version"] == "v2 (fixed)"]
        self.assertEqual(len(ifv2_rows), 1)
        self.assertGreater(ifv2_rows[0]["delta_roc_vs_legacy"], 0.5)

    def test_server_csv_formula_injection_and_malformed_mempool_json(self):
        from backend.api.investigation import safe_csv_value
        self.assertTrue(safe_csv_value("=CMD|'/C calc'!A0").startswith("'="))
        self.assertTrue(safe_csv_value("  +SUM(A1:A2)").startswith("'"))
        self.assertTrue(safe_csv_value("@1+1").startswith("'@"))
        self.assertEqual(safe_csv_value("tx-1042-001"), "tx-1042-001")

        csv_res = self.client.get("/api/v1/report/W-1042/csv?limit=10")
        self.assertEqual(csv_res.status_code, 200)
        self.assertIn("text/csv", csv_res.headers.get("content-type", ""))
        self.assertIn("attachment; filename=\"transactions_W-1042.csv\"", csv_res.headers.get("content-disposition", ""))
        self.assertIn("data_provenance", csv_res.text.splitlines()[0])
        self.assertIn("synthetic_demo_case", csv_res.text)

        # Malformed upstream JSON should degrade gracefully without crashing
        scored = mempool_service._score_live_recent_tx({"txid": None, "fee": "not-a-num", "vsize": 0, "value": "bad"})
        self.assertEqual(scored["value_btc"], 0.0)
        self.assertEqual(scored["fee_sat"], 0)
        self.assertGreaterEqual(scored["vsize"], 1)

        inv_res = self.client.get("/api/v1/investigation/W-1042")
        self.assertEqual(inv_res.status_code, 200)
        self.assertEqual(inv_res.json()["data_provenance"], "synthetic_demo_case")
        self.assertRegex(inv_res.json()["accessed_at_24h"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

        # Elliptic inspect graph includes edge cap metadata
        top_tx = self.client.get("/api/v1/model/replay/top?limit=1").json()["items"][0]["tx_id"]
        insp = self.client.get(f"/api/v1/model/replay/tx/{top_tx}?hops=2").json()
        self.assertEqual(insp["graph"]["edge_cap"], 180)
        self.assertLessEqual(len(insp["graph"]["edges"]), 180)

    def test_graph_cycle_protection_and_edge_cap(self):
        import networkx as nx
        from backend.services.graph_service import GraphService

        svc = GraphService()
        g = nx.DiGraph()
        g.add_node("X1", risk_score=80.0, risk_level="HIGH", degree=2, fan_in=1, fan_out=1)
        g.add_node("X2", risk_score=75.0, risk_level="HIGH", degree=2, fan_in=1, fan_out=1)
        g.add_node("X3", risk_score=70.0, risk_level="HIGH", degree=2, fan_in=1, fan_out=1)
        g.add_edge("X1", "X2", amount_btc=1.5, is_suspicious=True, timestamp="2026-04-25 10:00")
        g.add_edge("X2", "X3", amount_btc=1.2, is_suspicious=True, timestamp="2026-04-25 11:00")
        g.add_edge("X3", "X1", amount_btc=1.0, is_suspicious=True, timestamp="2026-04-25 12:00")
        svc._graph = g

        traced = svc.trace_suspicious_path("X1")
        self.assertEqual(traced["path"], ["X1", "X2", "X3"])
        self.assertEqual(len(traced["path"]), len(set(traced["path"])))
        self.assertTrue(traced["cycle_detected"])
        self.assertAlmostEqual(traced["total_amount_btc"], 2.7, places=4)

        sub = svc.get_neighborhood_subgraph("X1", hops=2)
        self.assertFalse(sub["truncated"])
        self.assertEqual(sub["edge_cap"], 300)

    def test_prod_auth_fails_closed_without_writing_creds_file(self):
        import os
        import tempfile
        from unittest import mock
        from backend.services import auth_service as auth_mod
        from backend.services import database as db_mod
        from backend.services.auth_store import auth_store

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tmp_db = tmp_dir / "test_auth.db"
            creds_path = tmp_dir / "demo_credentials.local.txt"
            clean_env = {
                "ENV": "production",
                "DATABASE_URL": "",
                "AAI_ADMIN_PASSWORD": "",
                "AAI_ML_PASSWORD": "",
                "AAI_XML_PASSWORD": "",
                "AAI_ANALYST_PASSWORD": "",
                "AAI_VIEWER_PASSWORD": "",
            }
            with mock.patch.dict(os.environ, clean_env, clear=False), \
                 mock.patch.object(db_mod, "DB_PATH", tmp_db), \
                 mock.patch.object(auth_mod, "DATA_DIR", tmp_dir), \
                 mock.patch.object(auth_mod, "DEMO_CREDS_PATH", creds_path):
                auth_store.reset_init_cache()
                try:
                    svc = auth_mod.AuthService()
                    self.assertFalse(creds_path.exists())
                    self.assertFalse(svc.has_configured_users())
                    sess, code, _ = svc.login("ml_lead", "anything")
                    self.assertIsNone(sess)
                    self.assertEqual(code, 503)
                finally:
                    auth_store.reset_init_cache()

    def test_prod_admin_role_can_update_and_viewer_is_read_only(self):
        import os
        import tempfile
        from unittest import mock
        from backend.services import auth_service as auth_mod
        from backend.services import database as db_mod
        from backend.services.auth_store import auth_store

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tmp_db = tmp_dir / "test_auth.db"
            creds_path = tmp_dir / "demo_credentials.local.txt"
            prod_env = {
                "ENV": "production",
                "DATABASE_URL": "",
                "AAI_ADMIN_PASSWORD": "TestAdminOnlyPassword1!",
                "AAI_VIEWER_PASSWORD": "TestViewerOnlyPassword1!",
                "AAI_ML_PASSWORD": "",
                "AAI_XML_PASSWORD": "",
                "AAI_ANALYST_PASSWORD": "",
            }
            with mock.patch.dict(os.environ, prod_env, clear=False), \
                 mock.patch.object(db_mod, "DB_PATH", tmp_db), \
                 mock.patch.object(auth_mod, "DATA_DIR", tmp_dir), \
                 mock.patch.object(auth_mod, "DEMO_CREDS_PATH", creds_path):
                auth_store.reset_init_cache()
                try:
                    svc = auth_mod.AuthService()
                    self.assertFalse(creds_path.exists())
                    adm, code_a, _ = svc.login("admin", "TestAdminOnlyPassword1!")
                    self.assertEqual(code_a, 200)
                    self.assertTrue(adm["can_update_model"])
                    self.assertTrue(adm["can_edit_alerts"])
                    self.assertTrue(adm["can_view_audit"])

                    vwr, code_v, _ = svc.login("viewer_demo", "TestViewerOnlyPassword1!")
                    self.assertEqual(code_v, 200)
                    self.assertFalse(vwr["can_update_model"])
                    self.assertFalse(vwr["can_edit_alerts"])
                    self.assertFalse(vwr["can_view_audit"])
                finally:
                    auth_store.reset_init_cache()

    def test_retrain_blocked_in_free_tier_production(self):
        import os
        import re
        from unittest import mock
        from backend.services.auth_service import DEMO_CREDS_PATH

        creds = {}
        for line in DEMO_CREDS_PATH.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^(\w+)\s*\|\s*role=(\w+)\s*\|\s*password=(.+)$", line.strip())
            if m:
                creds[m.group(1)] = m.group(3).strip()

        lg = self.client.post("/api/v1/auth/login", json={"username": "ml_lead", "password": creds["ml_lead"]})
        self.assertEqual(lg.status_code, 200)
        hdr = {"Authorization": f"Bearer {lg.json()['token']}"}
        try:
            with mock.patch.dict(os.environ, {"ENV": "production", "ALLOW_IN_CONTAINER_RETRAIN": ""}, clear=False):
                res = self.client.post("/api/v1/model/retrain-iforest", headers=hdr)
                self.assertEqual(res.status_code, 409)
                self.assertIn("512 MB", res.json()["detail"])
        finally:
            self.client.post("/api/v1/auth/logout", headers=hdr)

    def test_v23_hashing_policy_cookie_csrf_and_xff(self):
        import os
        import tempfile
        from unittest import mock
        from starlette.requests import Request
        from backend.services import auth_service as auth_mod

        # 1. Weak password rejected; strict policy enforces >= 12
        ok_short, _ = auth_mod.validate_password_policy("admin", "123456")
        self.assertFalse(ok_short)
        ok_common, _ = auth_mod.validate_password_policy("admin", "password123")
        self.assertFalse(ok_common)
        with mock.patch.dict(os.environ, {"STRICT_PASSWORD_POLICY": "true", "PASSWORD_MIN_LENGTH": "12"}, clear=False):
            ok_10, _ = auth_mod.validate_password_policy("ml_lead", "ValidTen1!")
            self.assertFalse(ok_10)
            ok_14, _ = auth_mod.validate_password_policy("ml_lead", "VeryStrongPass!99")
            self.assertTrue(ok_14)

        # 2. Password hashing upgrades legacy PBKDF2 to scrypt/argon2id in temp SQLite store (no auth_users.json)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            tmp_db = tmp_dir / "test_migrate.db"
            creds_path = tmp_dir / "demo_credentials.local.txt"
            import hashlib
            from backend.services import database as db_mod
            from backend.services.auth_store import auth_store

            salt = b"0123456789abcdef"
            dk = hashlib.pbkdf2_hmac("sha256", b"LegacyStrongPw!1", salt, 120_000)
            legacy_hash = f"pbkdf2_sha256$120000${salt.hex()}${dk.hex()}"
            with mock.patch.dict(os.environ, {"ENV": "development", "DATABASE_URL": ""}, clear=False), \
                 mock.patch.object(db_mod, "DB_PATH", tmp_db), \
                 mock.patch.object(auth_mod, "DATA_DIR", tmp_dir), \
                 mock.patch.object(auth_mod, "DEMO_CREDS_PATH", creds_path):
                auth_store.reset_init_cache()
                try:
                    auth_store.ensure_initialized()
                    auth_store.seed_user_if_missing("ml_lead", legacy_hash, "ml_engineer", "2026-12-22 00:00:00 UTC")
                    svc = auth_mod.AuthService()
                    sess, code, _ = svc.login("ml_lead", "LegacyStrongPw!1", client_ip="10.0.0.1")
                    self.assertEqual(code, 200)
                    migrated = auth_store.get_user("ml_lead")
                    self.assertTrue(migrated["password_hash"].startswith(("$argon2id$", "$scrypt$")))
                    self.assertFalse((tmp_dir / "auth_users.json").exists())
                finally:
                    auth_store.reset_init_cache()

        # 3. Right-side X-Forwarded-For ignores spoofed leftmost IP
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/health",
            "headers": [(b"x-forwarded-for", b"9.9.9.9, 203.0.113.5")],
            "client": ("127.0.0.1", 1234),
        }
        req = Request(scope)
        with mock.patch.dict(os.environ, {"ENV": "production", "TRUSTED_PROXY_HOPS": "1"}, clear=False):
            self.assertEqual(auth_mod.get_client_ip(req), "203.0.113.5")

        # 4. HttpOnly SameSite=Strict cookie issued & cross-origin cookie mutation rejected (CSRF 403)
        import re
        from backend.services.auth_service import DEMO_CREDS_PATH
        creds = {}
        for line in DEMO_CREDS_PATH.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^(\w+)\s*\|\s*role=(\w+)\s*\|\s*password=(.+)$", line.strip())
            if m:
                creds[m.group(1)] = m.group(3).strip()

        cookie_client = TestClient(app)
        lg = cookie_client.post("/api/v1/auth/login", json={"username": "analyst_demo", "password": creds["analyst_demo"]})
        self.assertEqual(lg.status_code, 200)
        set_cookie = lg.headers.get("set-cookie", "").lower()
        self.assertIn("bs_session=", set_cookie)
        self.assertIn("httponly", set_cookie)
        self.assertIn("samesite=strict", set_cookie)
        try:
            csrf_bad = cookie_client.patch(
                "/api/v1/alerts/A-1042",
                json={"status": "Reviewing"},
                headers={"Origin": "https://evil.example"},
            )
            self.assertEqual(csrf_bad.status_code, 403)
        finally:
            cookie_client.post("/api/v1/auth/logout")

    def test_v23_audit_chain_ml_integrity_db_wal_and_sri(self):
        import os
        import tempfile
        from unittest import mock
        from backend.services.audit_integrity import verify_audit_chain
        from backend.services.database import get_db_connection
        from ml.integrity import verify_artifact_sha256

        # 1. Audit chain valid
        chk = verify_audit_chain()
        self.assertTrue(chk["valid"])

        # 2. Pure-JSON fusion params & SHA-256 manifest enabled
        st = self.client.get("/api/v1/model/status").json()
        self.assertTrue(st["security"]["artifact_sha256_manifest"])
        self.assertTrue(st["security"]["zero_runtime_joblib_fusion"])

        # 3. Manifest tamper rejection
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            art = tdir / "model.pkl"
            art.write_bytes(b"good")
            man = tdir / "manifest.sha256"
            man.write_text("0" * 64 + "  model.pkl\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_artifact_sha256(art, manifest_path=man)

        # 4. SQLite WAL mode & indexes present; W-1042 vs W-981 source_mode
        conn = get_db_connection()
        try:
            jmode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(str(jmode).lower(), "wal")
            idxs = {r[1] for r in conn.execute("PRAGMA index_list('transactions')").fetchall()}
            self.assertIn("idx_tx_source", idxs)
        finally:
            conn.close()

        self.assertEqual(self.client.get("/api/v1/wallet/W-1042/risk").json()["source_mode"], "curated_demo_fixture")
        self.assertEqual(self.client.get("/api/v1/wallet/W-981/risk").json()["source_mode"], "dynamic_computed")

        # 5. REQUIRE_AUTH_FOR_REPORTS=true blocks unauth report/CSV access
        with mock.patch.dict(os.environ, {"REQUIRE_AUTH_FOR_REPORTS": "true"}, clear=False):
            r_unauth = self.client.get("/api/v1/report/W-1042")
            self.assertEqual(r_unauth.status_code, 401)
            c_unauth = self.client.get("/api/v1/report/W-1042/csv")
            self.assertEqual(c_unauth.status_code, 401)

        # 6. SRI integrity attributes present on vendored scripts in HTML
        html = self.client.get("/").text
        self.assertIn('integrity="sha384-9nhczxUqK87bcKHh20fSQcTGD4qq5GhayNYSYWqwBkINBhOfQLg/P5HG5lF1urn4"', html)
        self.assertIn('integrity="sha384-J7Q85oZE4GJ/e7+n2aOQsLXfDwwfnA8S2nZAL5BpFsfpCF84zQD7LroZ/dMnLgex"', html)


if __name__ == "__main__":
    unittest.main()
