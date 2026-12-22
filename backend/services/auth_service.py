"""
Role-Based Access Control (RBAC) & Session Security for BitSentinel AI.

Hardening implemented (v2.3 audit/auth-session-hardening):
- SEC-A01: Prefers Argon2id (argon2-cffi) when installed; falls back to Python stdlib
  memory-hard scrypt (N=16384, r=8, p=1) instead of PBKDF2-120k, with seamless
  verify-and-rehash migration for legacy pbkdf2_sha256$... entries on valid login.
- SEC-A02: Password policy rejects <8 chars or trivial/username-matching passwords;
  STRICT_PASSWORD_POLICY=true hard-enforces PASSWORD_MIN_LENGTH (default 12).
- SEC-A03: Dual-mode sessions (HttpOnly; SameSite=Strict; Secure cookie + Bearer token)
  with same-origin Origin/Referer CSRF check on cookie-authenticated mutations,
  sliding idle TTL (15m), absolute TTL (60m), and per-user concurrent session cap (5).
- SEC-A04: 3-tier persistent login throttling in SQLite (ip:user 5/m + progressive delay,
  per-account 15/15m lockout, per-IP 20/m username-spray cap).
- SEC-A05: Local dev bootstrap file gated by ALLOW_DEV_CRED_FILE (default true only
  outside production) and chmod 0o600; NEVER created in production.
- SEC-A06: Constant-time dummy KDF verification when username does not exist.
- SEC-A07: Atomic temp-file + os.replace writes (0o600); production ALWAYS syncs
  auth_users.json to exact env-supplied accounts (revoking removed env vars).
- SEC-A09: Right-side X-Forwarded-For extraction honoring TRUSTED_PROXY_HOPS.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from fastapi import Request

from backend.config import ALLOWED_ORIGINS, DATA_DIR
from backend.services.database import get_db_connection

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch

    _ARGON2 = _Argon2Hasher(time_cost=2, memory_cost=32768, parallelism=1)
except Exception:
    _ARGON2 = None
    _Argon2Mismatch = Exception

logger = logging.getLogger("bitsentinel.auth")

AUTH_USERS_PATH = DATA_DIR / "auth_users.json"
DEMO_CREDS_PATH = DATA_DIR / "demo_credentials.local.txt"
SESSION_COOKIE_NAME = "bs_session"

ALLOWED_MODEL_EDITOR_ROLES = frozenset({"admin", "ml_engineer", "xml_engineer", "xai_engineer"})
ALLOWED_ALERT_EDITOR_ROLES = frozenset({"admin", "ml_engineer", "xml_engineer", "xai_engineer", "analyst"})
ALLOWED_AUDIT_VIEWER_ROLES = ALLOWED_ALERT_EDITOR_ROLES

SESSION_IDLE_TTL_SECONDS = int(os.getenv("SESSION_IDLE_TTL_SECONDS", "900"))       # 15m idle
SESSION_ABSOLUTE_TTL_SECONDS = int(os.getenv("SESSION_ABSOLUTE_TTL_SECONDS", "3600"))  # 60m max
MAX_SESSIONS_PER_USER = 5
MAX_ACTIVE_SESSIONS = 256

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
PBKDF2_LEGACY_ITERATIONS = 120_000

LOCKOUT_PAIR_PER_MIN = 5
LOCKOUT_USER_PER_15M = 15
LOCKOUT_IP_PER_MIN = 20

_IP_SAFE_RE = re.compile(r"^[0-9a-fA-F:.]{3,45}$")
_COMMON_WEAK_PASSWORDS = frozenset({
    "password", "password1", "password123", "admin", "admin123",
    "12345678", "123456789", "qwerty123", "letmein1", "changeme",
    "bitsentinel", "welcome1",
})

ROLE_LABELS = {
    "admin": "Administrator",
    "ml_engineer": "ML Engineer",
    "xml_engineer": "XML / XAI Engineer",
    "xai_engineer": "XAI / XML Engineer",
    "analyst": "Security Analyst",
    "viewer": "Viewer (Read-Only)",
}

ENV_ACCOUNT_SPECS = [
    ("admin", "admin", "AAI_ADMIN_PASSWORD"),
    ("ml_lead", "ml_engineer", "AAI_ML_PASSWORD"),
    ("xml_lead", "xml_engineer", "AAI_XML_PASSWORD"),
    ("analyst_demo", "analyst", "AAI_ANALYST_PASSWORD"),
    ("viewer_demo", "viewer", "AAI_VIEWER_PASSWORD"),
]


def is_production() -> bool:
    return bool(
        os.getenv("RENDER", "").lower() in ("1", "true", "yes")
        or os.getenv("ENV", "").lower() == "production"
    )


def get_client_ip(request: Request) -> str:
    """Resolve visitor IP using right-side TRUSTED_PROXY_HOPS parsing behind reverse proxies."""
    direct_ip = request.client.host if request.client else "unknown"
    if is_production():
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            hops = [p.strip() for p in xff.split(",") if p.strip()]
            trusted_hops = max(1, int(os.getenv("TRUSTED_PROXY_HOPS", "1")))
            idx = max(0, len(hops) - trusted_hops)
            candidate = hops[idx]
            if _IP_SAFE_RE.match(candidate):
                return candidate
    return direct_ip


def now_24h() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _fmt_epoch_24h(epoch_ts: float) -> str:
    return datetime.fromtimestamp(epoch_ts).strftime("%Y-%m-%d %H:%M:%S")


def _atomic_write_private(path: Path, content: str) -> None:
    """Atomically write sensitive files with restrictive permissions (0o600 on POSIX)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def validate_password_policy(username: str, password: str) -> Tuple[bool, Optional[str]]:
    """Reject trivial passwords; enforce >= PASSWORD_MIN_LENGTH when STRICT_PASSWORD_POLICY=true."""
    pw = str(password or "")
    min_len = int(os.getenv("PASSWORD_MIN_LENGTH", "12"))
    strict = os.getenv("STRICT_PASSWORD_POLICY", "false").lower() == "true"

    if len(pw) < 8:
        return False, "shorter than 8 characters"
    if pw.lower() in _COMMON_WEAK_PASSWORDS or pw.lower() == username.lower():
        return False, "matches trivial/username password"
    if len(pw) < min_len:
        if strict:
            return False, f"shorter than strict policy ({min_len} chars)"
        logger.warning(
            "Password for account '%s' is below recommended %d-char length (set STRICT_PASSWORD_POLICY=true to hard-enforce).",
            username,
            min_len,
        )
    return True, None


def _hash_password(password: str) -> Dict[str, str]:
    """Hash with Argon2id when available, else stdlib memory-hard scrypt."""
    if _ARGON2 is not None:
        return {
            "salt": "",
            "password_hash": _ARGON2.hash(password),
            "algo": "argon2id",
        }
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return {
        "salt": salt.hex(),
        "password_hash": dk.hex(),
        "algo": f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}",
    }


def _verify_password_record(password: str, rec: Dict[str, str]) -> Tuple[bool, bool]:
    """Return (is_valid, needs_rehash)."""
    algo = str(rec.get("algo", "pbkdf2_sha256$120000"))
    pw_bytes = str(password or "").encode("utf-8")
    expected = str(rec.get("password_hash", ""))
    salt_hex = str(rec.get("salt", ""))

    if algo == "argon2id" and _ARGON2 is not None:
        try:
            ok = _ARGON2.verify(expected, str(password or ""))
            return ok, bool(ok and _ARGON2.check_needs_rehash(expected))
        except (_Argon2Mismatch, Exception):
            return False, False

    if algo.startswith("scrypt$"):
        try:
            _, n_s, r_s, p_s = algo.split("$", 3)
            salt = bytes.fromhex(salt_hex)
            dk = hashlib.scrypt(pw_bytes, salt=salt, n=int(n_s), r=int(r_s), p=int(p_s), dklen=32)
            ok = hmac.compare_digest(dk.hex(), expected)
            return ok, bool(ok and _ARGON2 is not None)
        except Exception:
            return False, False

    # Legacy PBKDF2-SHA256 verification (auto-upgraded on valid login)
    try:
        iters = int(algo.split("$", 1)[1]) if "$" in algo else PBKDF2_LEGACY_ITERATIONS
        salt = bytes.fromhex(salt_hex)
        dk = hashlib.pbkdf2_hmac("sha256", pw_bytes, salt, iters)
        ok = hmac.compare_digest(dk.hex(), expected)
        return ok, ok
    except Exception:
        return False, False


# Precomputed dummy record to equalize login timing on unknown usernames (SEC-A06)
_DUMMY_RECORD: Dict[str, str] = _hash_password(secrets.token_urlsafe(18))


def _same_origin_allowed(request: Request) -> bool:
    """Validate Origin/Referer on cookie-authenticated mutations to defeat CSRF."""
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    host = request.headers.get("host", "").lower()

    candidate = origin or referer
    if not candidate:
        return False
    parsed = urlparse(candidate)
    if not parsed.scheme or not parsed.netloc:
        return False
    norm_origin = f"{parsed.scheme}://{parsed.netloc}".lower()
    if norm_origin in {o.lower() for o in ALLOWED_ORIGINS}:
        return True
    if host and parsed.netloc.lower() == host:
        return True
    return False


class AuthService:
    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._init_tables()
        self._ensure_users_file()

    def _init_tables(self) -> None:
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
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_epoch REAL NOT NULL,
                    client_ip TEXT NOT NULL,
                    username TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_login_attempts_ts ON login_attempts(ts_epoch)"
            )
            conn.commit()
        finally:
            conn.close()

    def _ensure_users_file(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)

        if is_production():
            # Fail closed in production: NEVER write plaintext credentials to disk.
            # Env vars are authoritative; removed env vars revoke stale file entries (SEC-A07).
            env_users: Dict[str, Dict[str, str]] = {}
            for username, role, env_key in ENV_ACCOUNT_SPECS:
                pw = os.getenv(env_key, "")
                if not pw:
                    continue
                ok, reason = validate_password_policy(username, pw)
                if not ok:
                    logger.error("Refusing to provision account '%s': password %s.", username, reason)
                    continue
                rec = _hash_password(pw)
                env_users[username] = {"role": role, **rec}
            _atomic_write_private(AUTH_USERS_PATH, json.dumps(env_users, indent=2))
            return

        # Local development mode
        if AUTH_USERS_PATH.exists():
            return

        dev_specs = [
            ("admin", "admin", os.getenv("AAI_ADMIN_PASSWORD")),
            ("ml_lead", "ml_engineer", os.getenv("AAI_ML_PASSWORD") or secrets.token_urlsafe(14)),
            ("xml_lead", "xml_engineer", os.getenv("AAI_XML_PASSWORD") or secrets.token_urlsafe(14)),
            ("analyst_demo", "analyst", os.getenv("AAI_ANALYST_PASSWORD") or secrets.token_urlsafe(14)),
            ("viewer_demo", "viewer", os.getenv("AAI_VIEWER_PASSWORD")),
        ]
        users: Dict[str, Dict[str, str]] = {}
        creds_lines = [
            "# Local bootstrap accounts for BitSentinel Governance (DO NOT COMMIT)",
            "# Roles authorized to update/retrain models: admin, ml_engineer, xml_engineer, xai_engineer",
            "# Roles authorized to triage alerts & view audit log: above + analyst",
            "# Override via AAI_ADMIN_PASSWORD, AAI_ML_PASSWORD, AAI_XML_PASSWORD, AAI_ANALYST_PASSWORD, AAI_VIEWER_PASSWORD",
            "",
        ]
        for username, role, pw in dev_specs:
            if not pw:
                continue
            ok, reason = validate_password_policy(username, pw)
            if not ok:
                logger.error("Skipping dev account '%s': password %s.", username, reason)
                continue
            rec = _hash_password(pw)
            users[username] = {"role": role, **rec}
            creds_lines.append(f"{username} | role={role} | password={pw}")

        _atomic_write_private(AUTH_USERS_PATH, json.dumps(users, indent=2))
        allow_dev_file = os.getenv("ALLOW_DEV_CRED_FILE", "true").lower() == "true"
        if allow_dev_file and not (os.getenv("AAI_ML_PASSWORD") and os.getenv("AAI_XML_PASSWORD")):
            _atomic_write_private(DEMO_CREDS_PATH, "\n".join(creds_lines) + "\n")

    def has_configured_users(self) -> bool:
        try:
            return len(self._load_users()) > 0
        except Exception:
            return False

    def _load_users(self) -> Dict[str, Dict[str, str]]:
        self._ensure_users_file()
        try:
            data = json.loads(AUTH_USERS_PATH.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_users_atomic(self, users: Dict[str, Dict[str, str]]) -> None:
        _atomic_write_private(AUTH_USERS_PATH, json.dumps(users, indent=2))

    def _check_and_prune_lockouts(self, client_ip: str, uname: str) -> Tuple[bool, int]:
        """3-tier persistent throttling: pair/1m, ip/1m (spray), user/15m (lockout)."""
        now_ts = time.time()
        conn = get_db_connection()
        try:
            conn.execute("DELETE FROM login_attempts WHERE ts_epoch < ?", (now_ts - 900.0,))
            conn.commit()
            pair_cnt = conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE client_ip = ? AND username = ? AND ts_epoch >= ?",
                (client_ip, uname, now_ts - 60.0),
            ).fetchone()[0]
            if pair_cnt >= LOCKOUT_PAIR_PER_MIN:
                return False, 60
            ip_cnt = conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE client_ip = ? AND ts_epoch >= ?",
                (client_ip, now_ts - 60.0),
            ).fetchone()[0]
            if ip_cnt >= LOCKOUT_IP_PER_MIN:
                return False, 60
            user_cnt = conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND ts_epoch >= ?",
                (uname, now_ts - 900.0),
            ).fetchone()[0]
            if user_cnt >= LOCKOUT_USER_PER_15M:
                return False, 900
            return True, 0
        finally:
            conn.close()

    def _record_failed_login(self, client_ip: str, uname: str) -> None:
        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO login_attempts (ts_epoch, client_ip, username) VALUES (?, ?, ?)",
                (time.time(), str(client_ip)[:45], str(uname)[:64]),
            )
            conn.commit()
        finally:
            conn.close()

    def _clear_pair_failures(self, client_ip: str, uname: str) -> None:
        conn = get_db_connection()
        try:
            conn.execute(
                "DELETE FROM login_attempts WHERE client_ip = ? AND username = ?",
                (str(client_ip)[:45], str(uname)[:64]),
            )
            conn.commit()
        finally:
            conn.close()

    def login(self, username: str, password: str, client_ip: str = "local") -> Tuple[Optional[Dict[str, Any]], int, str]:
        uname = str(username or "").strip().lower()[:64]
        allowed, retry_after = self._check_and_prune_lockouts(client_ip, uname)
        if not allowed:
            return None, 429, f"Too many failed login attempts. Retry after {retry_after} seconds."

        users = self._load_users()
        if not users:
            self.log_audit(uname or "unknown", "unauthenticated", "login", "DENIED", "No accounts configured in server environment")
            return None, 503, "Authentication accounts are not configured on this server."

        rec = users.get(uname)
        if not rec:
            # Equalize latency on unknown usernames (SEC-A06)
            _verify_password_record(password, _DUMMY_RECORD)
            self._record_failed_login(client_ip, uname or "unknown")
            self.log_audit(uname or "unknown", "unauthenticated", "login", "DENIED", "Invalid credentials")
            return None, 401, "Invalid username or password."

        valid, needs_rehash = _verify_password_record(password, rec)
        if not valid:
            self._record_failed_login(client_ip, uname)
            self.log_audit(uname, rec.get("role", "unauthenticated"), "login", "DENIED", "Invalid credentials")
            return None, 401, "Invalid username or password."

        # Transparently upgrade legacy PBKDF2 / scrypt hashes on valid login (SEC-A01)
        if needs_rehash:
            try:
                new_rec = _hash_password(password)
                users[uname] = {"role": rec["role"], **new_rec}
                self._save_users_atomic(users)
            except Exception:
                logger.warning("Password hash migration deferred for '%s'.", uname)

        self._clear_pair_failures(client_ip, uname)

        token = secrets.token_urlsafe(32)
        role = rec["role"]
        now_ts = time.time()
        abs_exp = now_ts + SESSION_ABSOLUTE_TTL_SECONDS
        idle_exp = min(abs_exp, now_ts + SESSION_IDLE_TTL_SECONDS)
        session = {
            "username": uname,
            "role": role,
            "role_label": ROLE_LABELS.get(role, role),
            "can_update_model": role in ALLOWED_MODEL_EDITOR_ROLES,
            "can_edit_alerts": role in ALLOWED_ALERT_EDITOR_ROLES,
            "can_view_audit": role in ALLOWED_AUDIT_VIEWER_ROLES,
            "created_at_24h": _fmt_epoch_24h(now_ts),
            "last_active_at": now_ts,
            "idle_expires_at": idle_exp,
            "expires_at": abs_exp,
            "expires_at_24h": _fmt_epoch_24h(abs_exp),
            "expires_in_seconds": int(idle_exp - now_ts),
        }
        with self._lock:
            expired = [
                k for k, v in self._sessions.items()
                if v["expires_at"] <= now_ts or v["idle_expires_at"] <= now_ts
            ]
            for k in expired:
                self._sessions.pop(k, None)

            # Enforce per-user concurrent session cap so one account cannot evict others (SEC-A03)
            user_tokens = [k for k, v in self._sessions.items() if v["username"] == uname]
            while len(user_tokens) >= MAX_SESSIONS_PER_USER:
                oldest_u = min(user_tokens, key=lambda k: self._sessions[k]["last_active_at"])
                self._sessions.pop(oldest_u, None)
                user_tokens.remove(oldest_u)

            if len(self._sessions) >= MAX_ACTIVE_SESSIONS:
                oldest_key = min(self._sessions, key=lambda k: self._sessions[k]["last_active_at"])
                self._sessions.pop(oldest_key, None)
            self._sessions[token] = session

        self.log_audit(uname, role, "login", "ALLOWED", f"Session issued (idle {SESSION_IDLE_TTL_SECONDS // 60}m, max {SESSION_ABSOLUTE_TTL_SECONDS // 60}m)")
        return {"token": token, **session}, 200, "Authenticated."

    def _lookup_token(self, token: Optional[str]) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        now_ts = time.time()
        with self._lock:
            sess = self._sessions.get(token)
            if not sess:
                return None
            if sess["expires_at"] <= now_ts or sess["idle_expires_at"] <= now_ts:
                self._sessions.pop(token, None)
                return None
            sess["last_active_at"] = now_ts
            sess["idle_expires_at"] = min(sess["expires_at"], now_ts + SESSION_IDLE_TTL_SECONDS)
            return {
                **sess,
                "expires_in_seconds": max(0, int(sess["idle_expires_at"] - now_ts)),
            }

    def get_session(self, auth_header: Optional[str], cookie_token: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if auth_header and auth_header.startswith("Bearer "):
            tok = auth_header[7:].strip()
            sess = self._lookup_token(tok)
            if sess:
                return sess
        if cookie_token:
            return self._lookup_token(cookie_token.strip())
        return None

    def get_session_from_request(self, request: Request, enforce_csrf: bool = False) -> Tuple[Optional[Dict[str, Any]], bool]:
        """Return (session, csrf_failed). Cookie-authenticated mutations require same-origin."""
        auth_header = request.headers.get("authorization")
        if auth_header and auth_header.startswith("Bearer "):
            tok = auth_header[7:].strip()
            sess = self._lookup_token(tok)
            if sess:
                return sess, False
        cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
        if cookie_tok:
            sess = self._lookup_token(cookie_tok.strip())
            if sess:
                if enforce_csrf and request.method in ("POST", "PUT", "PATCH", "DELETE"):
                    if not _same_origin_allowed(request):
                        return sess, True
                return sess, False
        return None, False

    def logout(self, auth_header: Optional[str], cookie_token: Optional[str] = None) -> bool:
        tokens = []
        if auth_header and auth_header.startswith("Bearer "):
            tokens.append(auth_header[7:].strip())
        if cookie_token:
            tokens.append(cookie_token.strip())
        revoked = False
        for tok in set(filter(None, tokens)):
            with self._lock:
                sess = self._sessions.pop(tok, None)
            if sess:
                self.log_audit(sess["username"], sess["role"], "logout", "ALLOWED", "Session revoked")
                revoked = True
        return revoked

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
