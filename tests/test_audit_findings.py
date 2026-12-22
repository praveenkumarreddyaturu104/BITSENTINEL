"""
Regression tests for FIX 1-7 and the Sign-In starting page (branch fix/audit-findings).
All tests use temporary data directories and mocked network calls.
"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.main import app
from backend.services import auth_service as auth_mod
from backend.services import audit_integrity as audit_mod
from backend.services import auth_store as store_mod
from backend.services import database as db_mod
from backend.services.mempool_service import MempoolService
from ml.ensemble_engine import ensemble_engine
from ml.integrity import load_manifest


class TestAuditFindingsRegressions(unittest.TestCase):
    # FIX 1: Manifest LF hashes & .gitattributes & ensemble load
    def test_fix1_manifest_lf_hashes_and_ensemble_loads(self):
        gitattrs = (BASE_DIR / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn("models/** -text", gitattrs)

        models_dir = BASE_DIR / "models"
        for rel in ("ensemble/fusion_params.json", "ensemble/iforest_v2_metrics.json", "manifest.sha256"):
            raw = (models_dir / rel).read_bytes()
            self.assertNotIn(b"\r\n", raw, f"Expected LF line endings in models/{rel}")

        entries = load_manifest(models_dir / "manifest.sha256")
        self.assertGreaterEqual(len(entries), 15)
        for rel, expected in entries.items():
            target = models_dir / rel
            self.assertTrue(target.exists(), f"Missing manifest artifact: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"Hash mismatch for {rel}")

        self.assertTrue(ensemble_engine.ensure_loaded())
        st = ensemble_engine.get_status()
        self.assertTrue(st["available"])

    # FIX 2: 404 must NOT open provider circuit; 429 / 5xx / timeout DO open circuit
    def test_fix2_mempool_404_does_not_trip_circuit(self):
        svc = MempoolService()
        primary = "mempool.emzy.de"
        with mock.patch.object(svc, "_safe_http_get", return_value=(404, "not found", 12.3)):
            res = svc.lookup_transaction("a" * 64)
            self.assertFalse(res["found"])
        self.assertEqual(svc._provider_state[primary]["cooldown_until"], 0.0)
        self.assertEqual(svc._provider_state[primary]["requests_fail"], 0)
        self.assertNotEqual(svc._provider_state[primary]["status"], "degraded")

        # Now confirm 503, 429, and Timeout DO trip circuit
        for code in (429, 503):
            svc_c = MempoolService()
            with mock.patch.object(svc_c, "_safe_http_get", return_value=(code, "err", 10.0)):
                svc_c.lookup_transaction("b" * 64)
            self.assertGreater(svc_c._provider_state[primary]["cooldown_until"], 0.0)
            self.assertEqual(svc_c._provider_state[primary]["status"], "degraded")

        svc_t = MempoolService()
        with mock.patch.object(svc_t, "_safe_http_get", side_effect=requests.exceptions.ReadTimeout("timeout")):
            svc_t.lookup_transaction("c" * 64)
        self.assertGreater(svc_t._provider_state[primary]["cooldown_until"], 0.0)

    # FIX 3: Separate hash chains, anon throttling, and legacy migration without middle deletion
    def test_fix3_separate_audit_chains_and_anon_throttling(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = Path(tmp) / "audit_test.db"
            tmp_creds = Path(tmp) / "demo_credentials.local.txt"
            with mock.patch.object(db_mod, "DB_PATH", tmp_db), \
                 mock.patch.object(auth_mod, "DEMO_CREDS_PATH", tmp_creds), \
                 mock.patch.object(store_mod, "MAX_AUTH_AUDIT_ROWS", 50), \
                 mock.patch.object(store_mod, "MAX_ANON_AUDIT_ROWS", 5):
                store_mod.auth_store.reset_init_cache()
                audit_mod._anon_recent.clear()
                try:
                    # Seed 2 authenticated entries
                    audit_mod.insert_chained_audit("2026-12-22 10:00:00", "admin", "admin", "update_thresholds", "ALLOWED", "a", is_anon=False)
                    audit_mod.insert_chained_audit("2026-12-22 10:01:00", "ml_lead", "ml_engineer", "login", "ALLOWED", "b", is_anon=False)

                    # Flood 12 anonymous entries — must cap anon chain at 5 and keep BOTH auth entries untouched
                    for i in range(12):
                        audit_mod.insert_chained_audit(
                            f"2026-12-22 10:02:{i:02d}", "anonymous", "unauthenticated", "login", "DENIED", f"flood-{i}",
                            is_anon=True, client_ip=f"10.0.0.{i}",
                        )

                    auth_rows = store_mod.auth_store.get_audit_log(limit=20, chain="auth")
                    anon_rows = store_mod.auth_store.get_audit_log(limit=20, chain="anon")
                    self.assertEqual(len(auth_rows), 2)
                    self.assertEqual(len(anon_rows), 5)

                    ver = audit_mod.verify_audit_chain()
                    self.assertTrue(ver["valid"])
                    self.assertEqual(ver["auth_chain"]["checked_rows"], 2)
                    self.assertEqual(ver["anon_chain"]["checked_rows"], 5)

                    # Throttle blocks duplicate anonymous event from same IP & action
                    svc = auth_mod.AuthService(sleep_fn=lambda _: None)
                    self.assertTrue(svc.log_anon_audit("198.51.100.7", "anonymous", "unauthenticated", "login", "DENIED", "first"))
                    self.assertFalse(svc.log_anon_audit("198.51.100.7", "anonymous", "unauthenticated", "login", "DENIED", "second"))

                    # Tamper with an anon row and confirm verify detects it
                    conn = db_mod.get_db_connection()
                    try:
                        conn.execute("UPDATE anon_audit_log SET details = 'TAMPERED' WHERE id = (SELECT MAX(id) FROM anon_audit_log)")
                        conn.commit()
                    finally:
                        conn.close()
                    ver_bad = audit_mod.verify_audit_chain()
                    self.assertFalse(ver_bad["valid"])
                    self.assertTrue(ver_bad["auth_chain"]["valid"])
                    self.assertFalse(ver_bad["anon_chain"]["valid"])
                finally:
                    store_mod.auth_store.reset_init_cache()
                    audit_mod._anon_recent.clear()

    # FIX 4: Distributed guessing slows attempts but NEVER locks out correct password from clean IP
    def test_fix4_distributed_guesses_do_not_lock_out_clean_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = Path(tmp) / "lockout_test.db"
            tmp_creds = Path(tmp) / "demo_credentials.local.txt"
            delays = []
            env = {
                "ENV": "production",
                "DATABASE_URL": "",
                "AAI_ADMIN_PASSWORD": "CleanStrongAdminPassword!9",
                "AAI_ML_PASSWORD": "",
                "AAI_XML_PASSWORD": "",
                "AAI_ANALYST_PASSWORD": "",
                "AAI_VIEWER_PASSWORD": "",
            }
            with mock.patch.dict(os.environ, env, clear=False), \
                 mock.patch.object(auth_mod, "DEMO_CREDS_PATH", tmp_creds), \
                 mock.patch.object(db_mod, "DB_PATH", tmp_db):
                store_mod.auth_store.reset_init_cache()
                try:
                    svc = auth_mod.AuthService(sleep_fn=lambda d: delays.append(d))
                    # 18 wrong guesses across 18 distinct attacker IPs
                    for i in range(18):
                        sess, code, _ = svc.login("admin", "WrongPassword!1", client_ip=f"192.0.2.{i+1}")
                        self.assertIsNone(sess)
                        self.assertEqual(code, 401)
                    self.assertTrue(any(d > 0 for d in delays), "Expected progressive backoff for distributed guessing")

                    # Correct password from a clean IP MUST still succeed (no username-wide hard lockout!)
                    ok_sess, ok_code, _ = svc.login("admin", "CleanStrongAdminPassword!9", client_ip="203.0.113.99")
                    self.assertEqual(ok_code, 200)
                    self.assertIsNotNone(ok_sess)

                    # Same (ip, user) repeated failures MUST still return 429
                    for _ in range(5):
                        svc.login("admin", "WrongAgain!1", client_ip="198.51.100.55")
                    blocked_sess, blocked_code, _ = svc.login("admin", "CleanStrongAdminPassword!9", client_ip="198.51.100.55")
                    self.assertIsNone(blocked_sess)
                    self.assertEqual(blocked_code, 429)
                finally:
                    store_mod.auth_store.reset_init_cache()

    # FIX 5: Anonymous GET /alerts hides updated_by & feedback_note; render.yaml enforces report auth
    def test_fix5_alerts_redaction_and_render_yaml(self):
        client = TestClient(app)
        db_mod.init_database()
        db_mod.seed_database()
        conn = db_mod.get_db_connection()
        try:
            conn.execute(
                "UPDATE alerts SET updated_by = 'secret_analyst', feedback_note = 'Private case note' WHERE alert_id = 'A-1042'"
            )
            conn.commit()
        finally:
            conn.close()

        anon_alerts = client.get("/api/v1/alerts").json()
        a1042_anon = next(a for a in anon_alerts if a["alert_id"] == "A-1042")
        self.assertIsNone(a1042_anon["updated_by"])
        self.assertEqual(a1042_anon["feedback_note"], "")

        # Restore alert row cleanly
        conn = db_mod.get_db_connection()
        try:
            conn.execute("UPDATE alerts SET updated_by = NULL, feedback_note = '' WHERE alert_id = 'A-1042'")
            conn.commit()
        finally:
            conn.close()

        ry = (BASE_DIR / "render.yaml").read_text(encoding="utf-8")
        self.assertIn("REQUIRE_AUTH_FOR_REPORTS", ry)
        self.assertIn('value: "true"', ry)
        self.assertIn("DATABASE_URL", ry)

    # FIX 6: Honest sample / standalone iforest_v2 labeling
    def test_fix6_honest_labelling(self):
        html = (BASE_DIR / "frontend" / "templates" / "index.html").read_text(encoding="utf-8")
        demo = (BASE_DIR / "presentation" / "DEMO_SCRIPT.md").read_text(encoding="utf-8")
        readme = (BASE_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("Total Transactions (Sample)", html)
        self.assertIn("iforest_v2 is standalone and NOT part of the fused score", html)
        self.assertNotIn("our unsupervised Isolation Forest scores W-1042 with a 0.91", demo)
        self.assertIn("NOT part of the fused score", demo)
        self.assertIn("NOT part of the fused score", readme)

    # FIX 7: No auth_users.json dependency, Postgres fail-closed, Argon2id-only guard, disable/reset revoke sessions
    def test_fix7_no_json_users_postgres_fail_closed_and_session_invalidation(self):
        src = (BASE_DIR / "backend" / "services" / "auth_service.py").read_text(encoding="utf-8")
        self.assertNotIn("AUTH_USERS_PATH", src)
        self.assertNotIn("auth_users.json", src)

        req = (BASE_DIR / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("psycopg", req)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_db = Path(tmp) / "pg_test.db"
            tmp_creds = Path(tmp) / "demo_credentials.local.txt"
            # Postgres unreachable in prod MUST fail closed without leaking DSN
            secret_dsn = "postgresql://user:supersecret@invalid.invalid:5432/db"
            with mock.patch.dict(os.environ, {"ENV": "production", "DATABASE_URL": secret_dsn}, clear=False), \
                 mock.patch.object(auth_mod, "DEMO_CREDS_PATH", tmp_creds), \
                 mock.patch.object(db_mod, "DB_PATH", tmp_db):
                store_mod.auth_store.reset_init_cache()
                with mock.patch.object(store_mod.auth_store, "_pg_connect", side_effect=RuntimeError("conn refused")):
                    with self.assertRaises(RuntimeError) as ctx:
                        auth_mod.AuthService()
                    self.assertNotIn("supersecret", str(ctx.exception))
                    self.assertNotIn(secret_dsn, str(ctx.exception))

            # Argon2id-only enforcement in Postgres mode
            with mock.patch.dict(os.environ, {"DATABASE_URL": secret_dsn}, clear=False):
                with self.assertRaises(ValueError):
                    store_mod.auth_store.seed_user_if_missing("bob", "$scrypt$16384$8$1$aa$bb", "analyst", "2026-12-22 00:00:00 UTC")

            # Production without DATABASE_URL logs warning
            with mock.patch.dict(os.environ, {"ENV": "production", "DATABASE_URL": "", "AAI_ADMIN_PASSWORD": "StrongAdminPassword!1"}, clear=False), \
                 mock.patch.object(auth_mod, "DEMO_CREDS_PATH", tmp_creds), \
                 mock.patch.object(db_mod, "DB_PATH", tmp_db):
                store_mod.auth_store.reset_init_cache()
                try:
                    with self.assertLogs("bitsentinel.auth", level="WARNING") as logs:
                        svc = auth_mod.AuthService()
                    self.assertTrue(any("NOT persistent" in m for m in logs.output))

                    # Disable & password reset immediately invalidate active sessions
                    s1, code1, _ = svc.login("admin", "StrongAdminPassword!1", client_ip="10.1.1.1")
                    self.assertEqual(code1, 200)
                    self.assertIsNotNone(svc.get_session(f"Bearer {s1['token']}"))
                    self.assertTrue(svc.disable_user("admin"))
                    self.assertIsNone(svc.get_session(f"Bearer {s1['token']}"))

                    store_mod.auth_store.set_user_active("admin", True)
                    s2, code2, _ = svc.login("admin", "StrongAdminPassword!1", client_ip="10.1.1.2")
                    self.assertEqual(code2, 200)
                    self.assertTrue(svc.reset_user_password("admin", "NewStrongAdminPassword!2"))
                    self.assertIsNone(svc.get_session(f"Bearer {s2['token']}"))
                    _, bad_old, _ = svc.login("admin", "StrongAdminPassword!1", client_ip="10.1.1.3")
                    self.assertEqual(bad_old, 401)
                    _, ok_new, _ = svc.login("admin", "NewStrongAdminPassword!2", client_ip="10.1.1.4")
                    self.assertEqual(ok_new, 200)
                finally:
                    store_mod.auth_store.reset_init_cache()

    # Sign-in starting page check
    def test_signin_starting_page_rendered(self):
        client = TestClient(app)
        html = client.get("/").text
        self.assertIn('id="signin-gate"', html)
        self.assertIn('id="signin-form"', html)
        self.assertNotIn('id="btn-signin-guest"', html)
        self.assertNotIn('id="signin-gate" hidden', html)
        self.assertNotIn("demo_credentials.local.txt", html)


if __name__ == "__main__":
    unittest.main()
