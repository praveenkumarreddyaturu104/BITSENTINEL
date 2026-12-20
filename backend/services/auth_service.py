"""
Role-Based Access Control (RBAC) for AAI Model Updates.

Security design:
- ONLY users with role in {'ml_engineer', 'xml_engineer', 'xai_engineer'} are
  authorized to update model thresholds or trigger model retraining.
- Passwords are NEVER hardcoded in source code. On first run, salted PBKDF2-SHA256
  password hashes (120,000 iterations) are stored in data/auth_users.json using
  either environment variables (AAI_ML_PASSWORD, AAI_XML_PASSWORD, AAI_ANALYST_PASSWORD)
  or CSPRNG-generated local bootstrap passwords written once to
  data/demo_credentials.local.txt.
- Session tokens are opaque CSPRNG strings held server-side with a 30-minute TTL
  and constant-time password verification via hmac.compare_digest.
- Every allowed and denied model-update attempt is logged persistently in SQLite
  table `model_audit_log` with 24-hour timestamps (YYYY-MM-DD HH:MM:SS).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from backend.config import DATA_DIR
from backend.services.database import get_db_connection

AUTH_USERS_PATH = DATA_DIR / "auth_users.json"
DEMO_CREDS_PATH = DATA_DIR / "demo_credentials.local.txt"

ALLOWED_MODEL_EDITOR_ROLES = frozenset({"ml_engineer", "xml_engineer", "xai_engineer"})
SESSION_TTL_SECONDS = 1800  # 30 minutes
PBKDF2_ITERATIONS = 120_000
MAX_FAILED_LOGINS_PER_MIN = 8

ROLE_LABELS = {
    "ml_engineer": "ML Engineer",
    "xml_engineer": "XML / XAI Engineer",
    "xai_engineer": "XAI / XML Engineer",
    "analyst": "Analyst (Read-Only)",
}


def now_24h() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _hash_password(password: str, salt_hex: Optional[str] = None) -> Tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt.hex(), dk.hex()


def _verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    _, candidate = _hash_password(password, salt_hex=salt_hex)
    return hmac.compare_digest(candidate, expected_hash_hex)


class AuthService:
    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._failed_logins: Dict[str, Deque[float]] = defaultdict(deque)
        self._init_audit_table()
        self._ensure_users_file()

    def _init_audit_table(self) -> None:
        conn = get_db_connection()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS model_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_24h TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details TEXT
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _ensure_users_file(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if AUTH_USERS_PATH.exists():
            return

        # Generate CSPRNG bootstrap passwords when env vars are not provided
        specs = [
            ("ml_lead", "ml_engineer", os.getenv("AAI_ML_PASSWORD") or secrets.token_urlsafe(12)),
            ("xml_lead", "xml_engineer", os.getenv("AAI_XML_PASSWORD") or secrets.token_urlsafe(12)),
            ("analyst_demo", "analyst", os.getenv("AAI_ANALYST_PASSWORD") or secrets.token_urlsafe(12)),
        ]
        users: Dict[str, Dict[str, str]] = {}
        creds_lines = [
            "# Local bootstrap accounts for BitSentinel AAI Model Governance (DO NOT COMMIT)",
            "# Roles authorized to update/retrain models: ml_engineer, xml_engineer, xai_engineer",
            "# Override anytime via AAI_ML_PASSWORD, AAI_XML_PASSWORD, AAI_ANALYST_PASSWORD",
            "",
        ]
        for username, role, pw in specs:
            salt_hex, hash_hex = _hash_password(pw)
            users[username] = {
                "role": role,
                "salt": salt_hex,
                "password_hash": hash_hex,
                "algo": f"pbkdf2_sha256${PBKDF2_ITERATIONS}",
            }
            creds_lines.append(f"{username} | role={role} | password={pw}")

        AUTH_USERS_PATH.write_text(json.dumps(users, indent=2), encoding="utf-8")
        # Write local credential file only if env vars weren't supplied
        if not (os.getenv("AAI_ML_PASSWORD") and os.getenv("AAI_XML_PASSWORD")):
            DEMO_CREDS_PATH.write_text("\n".join(creds_lines) + "\n", encoding="utf-8")

    def _load_users(self) -> Dict[str, Dict[str, str]]:
        self._ensure_users_file()
        return json.loads(AUTH_USERS_PATH.read_text(encoding="utf-8"))

    def _check_login_rate(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            dq = self._failed_logins[key]
            while dq and dq[0] < cutoff:
                dq.popleft()
            return len(dq) < MAX_FAILED_LOGINS_PER_MIN

    def _record_failed_login(self, key: str) -> None:
        with self._lock:
            self._failed_logins[key].append(time.monotonic())

    def login(self, username: str, password: str, client_ip: str = "local") -> Tuple[Optional[Dict[str, Any]], int, str]:
        uname = str(username or "").strip().lower()
        rate_key = f"{client_ip}:{uname}"
        if not self._check_login_rate(rate_key):
            return None, 429, "Too many failed login attempts. Wait 60 seconds."

        users = self._load_users()
        rec = users.get(uname)
        if not rec or not _verify_password(str(password or ""), rec["salt"], rec["password_hash"]):
            self._record_failed_login(rate_key)
            self.log_audit(uname or "unknown", rec["role"] if rec else "unauthenticated", "login", "DENIED", "Invalid credentials")
            return None, 401, "Invalid username or password."

        token = secrets.token_urlsafe(32)
        role = rec["role"]
        exp = time.time() + SESSION_TTL_SECONDS
        session = {
            "username": uname,
            "role": role,
            "role_label": ROLE_LABELS.get(role, role),
            "can_update_model": role in ALLOWED_MODEL_EDITOR_ROLES,
            "expires_at": exp,
            "expires_in_seconds": SESSION_TTL_SECONDS,
        }
        with self._lock:
            # Prune expired sessions opportunistically
            now_ts = time.time()
            expired = [k for k, v in self._sessions.items() if v["expires_at"] <= now_ts]
            for k in expired:
                self._sessions.pop(k, None)
            self._sessions[token] = session

        self.log_audit(uname, role, "login", "ALLOWED", f"Session issued (TTL {SESSION_TTL_SECONDS // 60}m)")
        return {"token": token, **session}, 200, "Authenticated."

    def get_session(self, auth_header: Optional[str]) -> Optional[Dict[str, Any]]:
        if not auth_header or not auth_header.startswith("Bearer "):
            return None
        token = auth_header[7:].strip()
        if not token:
            return None
        with self._lock:
            sess = self._sessions.get(token)
            if not sess:
                return None
            if sess["expires_at"] <= time.time():
                self._sessions.pop(token, None)
                return None
            return {
                **sess,
                "expires_in_seconds": max(0, int(sess["expires_at"] - time.time())),
            }

    def logout(self, auth_header: Optional[str]) -> bool:
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        token = auth_header[7:].strip()
        with self._lock:
            sess = self._sessions.pop(token, None)
        if sess:
            self.log_audit(sess["username"], sess["role"], "logout", "ALLOWED", "Session revoked")
            return True
        return False

    def log_audit(self, actor: str, role: str, action: str, outcome: str, details: str = "") -> None:
        conn = get_db_connection()
        try:
            conn.execute(
                """
                INSERT INTO model_audit_log (timestamp_24h, actor, role, action, outcome, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (now_24h(), str(actor)[:64], str(role)[:32], str(action)[:64], str(outcome)[:16], str(details)[:280]),
            )
            conn.commit()
        finally:
            conn.close()

    def get_audit_log(self, limit: int = 40) -> List[Dict[str, Any]]:
        conn = get_db_connection()
        try:
            rows = conn.execute(
                """
                SELECT id, timestamp_24h, actor, role, action, outcome, details
                FROM model_audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(100, int(limit))),),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


auth_service = AuthService()
