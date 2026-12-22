"""
Role-Based Access Control (RBAC) & Session Security for BitSentinel AI.

Fixes implemented (fix/audit-findings):
- FIX 3: Routes authenticated events to `model_audit_log` and anonymous/unauthenticated
  events (including failed logins & 401 attempts) to a separate throttled `anon_audit_log`
  hash chain so anonymous traffic can never evict authenticated entries.
- FIX 4: Keeps per-(ip, user) 5/min and per-ip 20/min hard limits, and replaces the
  username-wide hard lockout with distributed-guess progressive backoff so attackers
  cannot lock out legitimate users signing in with the correct password from a clean IP.
- FIX 7: Removes the legacy JSON user file dependency completely. Uses Postgres (`DATABASE_URL`,
  TLS required, Argon2id-only hashes) or SQLite locally. Seeds accounts from
  `AAI_*_PASSWORD` ONLY if missing at startup; never re-hashes per request. Fails closed
  in production when DATABASE_URL is set and unreachable; warns loudly when unset.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from fastapi import Request

from backend.config import ALLOWED_ORIGINS, DATA_DIR
from backend.services.audit_integrity import (
    allow_anonymous_audit,
    insert_chained_audit,
)
from backend.services.auth_store import auth_store

try:
    from argon2 import PasswordHasher as _Argon2Hasher
    from argon2.exceptions import VerifyMismatchError as _Argon2Mismatch

    _ARGON2 = _Argon2Hasher(time_cost=2, memory_cost=32768, parallelism=1)
except Exception:
    _ARGON2 = None
    _Argon2Mismatch = Exception

logger = logging.getLogger("bitsentinel.auth")

# Kept only for optional local dev bootstrap file write (never read back, never used in prod)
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
LOCKOUT_IP_PER_MIN = 20
DISTRIBUTED_BACKOFF_THRESHOLD = 10
DISTRIBUTED_BACKOFF_MAX_SEC = 2.0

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


def _write_dev_creds_private(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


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


def _hash_password_string(password: str, *, require_argon2: bool = False) -> str:
    """Return a single encoded hash string ($argon2id$... or $scrypt$... for local fallback)."""
    if _ARGON2 is not None:
        return _ARGON2.hash(password)
    if require_argon2:
        raise RuntimeError("Argon2id (argon2-cffi) is required when storing users in Postgres.")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return f"$scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}"


def _verify_password_hash(password: str, stored_hash: str) -> Tuple[bool, bool]:
    """Return (is_valid, needs_rehash)."""
    h = str(stored_hash or "")
    pw_str = str(password or "")
    pw_bytes = pw_str.encode("utf-8")

    if h.startswith("$argon2id$") and _ARGON2 is not None:
        try:
            ok = _ARGON2.verify(h, pw_str)
            return ok, bool(ok and _ARGON2.check_needs_rehash(h))
        except (_Argon2Mismatch, Exception):
            return False, False

    if h.startswith("$scrypt$"):
        try:
            parts = h.split("$")
            # ["", "scrypt", N, r, p, salt_hex, dk_hex]
            n_v, r_v, p_v, salt_hex, expected_hex = int(parts[2]), int(parts[3]), int(parts[4]), parts[5], parts[6]
            dk = hashlib.scrypt(pw_bytes, salt=bytes.fromhex(salt_hex), n=n_v, r=r_v, p=p_v, dklen=32)
            ok = hmac.compare_digest(dk.hex(), expected_hex)
            return ok, bool(ok and _ARGON2 is not None)
        except Exception:
            return False, False

    # Legacy pbkdf2 format safeguard (salt:hex or pbkdf2_sha256$iters$salt$hex)
    if h.startswith("pbkdf2_sha256$"):
        try:
            parts = h.split("$")
            iters, salt_hex, expected_hex = int(parts[1]), parts[2], parts[3]
            dk = hashlib.pbkdf2_hmac("sha256", pw_bytes, bytes.fromhex(salt_hex), iters)
            ok = hmac.compare_digest(dk.hex(), expected_hex)
            return ok, ok
        except Exception:
            return False, False
    return False, False


# Precomputed dummy hash to equalize login timing on unknown usernames (SEC-A06)
_DUMMY_HASH: str = _hash_password_string(secrets.token_urlsafe(18), require_argon2=False)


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
    def __init__(self, sleep_fn: Callable[[float], None] = time.sleep):
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._sleep_fn = sleep_fn
        self._startup_check_and_seed()

    def _startup_check_and_seed(self) -> None:
        if auth_store.is_postgres:
            # Production MUST fail closed if DATABASE_URL is set and unreachable (FIX 7)
            try:
                auth_store.ensure_initialized()
            except Exception as exc:
                if is_production():
                    raise RuntimeError(f"Fail-closed: Postgres auth store unreachable ({type(exc).__name__}).") from None
                logger.warning("Postgres auth store unreachable during dev init (%s).", type(exc).__name__)
                return
        else:
            if is_production():
                logger.warning(
                    "DATABASE_URL is unset in production; accounts, login throttling, and audit logs "
                    "are stored in ephemeral local SQLite and are NOT persistent across restarts."
                )
            auth_store.ensure_initialized()

        self._seed_missing_accounts()

    def _seed_missing_accounts(self) -> None:
        """Seed accounts from AAI_*_PASSWORD ONLY if missing (never rebuild/re-hash per request)."""
        created_at = now_utc_iso()
        require_a2 = auth_store.is_postgres

        if is_production():
            for username, role, env_key in ENV_ACCOUNT_SPECS:
                if auth_store.get_user(username) is not None:
                    continue
                pw = os.getenv(env_key, "")
                if not pw:
                    continue
                ok, reason = validate_password_policy(username, pw)
                if not ok:
                    logger.error("Refusing to seed account '%s': password %s.", username, reason)
                    continue
                pw_hash = _hash_password_string(pw, require_argon2=require_a2)
                auth_store.seed_user_if_missing(username, pw_hash, role, created_at)
            return

        # Local dev mode: seed defaults only if user table is empty
        if auth_store.count_active_users() > 0:
            return

        dev_specs = [
            ("admin", "admin", os.getenv("AAI_ADMIN_PASSWORD")),
            ("ml_lead", "ml_engineer", os.getenv("AAI_ML_PASSWORD") or secrets.token_urlsafe(14)),
            ("xml_lead", "xml_engineer", os.getenv("AAI_XML_PASSWORD") or secrets.token_urlsafe(14)),
            ("analyst_demo", "analyst", os.getenv("AAI_ANALYST_PASSWORD") or secrets.token_urlsafe(14)),
            ("viewer_demo", "viewer", os.getenv("AAI_VIEWER_PASSWORD")),
        ]
        creds_lines = [
            "# Local bootstrap accounts for BitSentinel Governance (DO NOT COMMIT)",
            "# Roles authorized to update/retrain models: admin, ml_engineer, xml_engineer, xai_engineer",
            "# Roles authorized to triage alerts & view audit log: above + analyst",
            "# Override via AAI_ADMIN_PASSWORD, AAI_ML_PASSWORD, AAI_XML_PASSWORD, AAI_ANALYST_PASSWORD, AAI_VIEWER_PASSWORD",
            "",
        ]
        wrote_any = False
        for username, role, pw in dev_specs:
            if not pw:
                continue
            ok, reason = validate_password_policy(username, pw)
            if not ok:
                logger.error("Skipping dev account '%s': password %s.", username, reason)
                continue
            pw_hash = _hash_password_string(pw, require_argon2=require_a2)
            if auth_store.seed_user_if_missing(username, pw_hash, role, created_at):
                creds_lines.append(f"{username} | role={role} | password={pw}")
                wrote_any = True

        allow_dev_file = os.getenv("ALLOW_DEV_CRED_FILE", "true").lower() == "true"
        if wrote_any and allow_dev_file and not (os.getenv("AAI_ML_PASSWORD") and os.getenv("AAI_XML_PASSWORD")):
            _write_dev_creds_private(DEMO_CREDS_PATH, "\n".join(creds_lines) + "\n")

    def has_configured_users(self) -> bool:
        try:
            return auth_store.count_active_users() > 0
        except Exception:
            return False

    def disable_user(self, username: str) -> bool:
        uname = str(username or "").strip().lower()
        ok = auth_store.set_user_active(uname, False)
        if ok:
            self.revoke_user_sessions(uname)
        return ok

    def reset_user_password(self, username: str, new_password: str) -> bool:
        uname = str(username or "").strip().lower()
        pw_hash = _hash_password_string(new_password, require_argon2=auth_store.is_postgres)
        ok = auth_store.update_password_hash(uname, pw_hash, invalidate_sessions=True)
        if ok:
            self.revoke_user_sessions(uname)
        return ok

    def revoke_user_sessions(self, username: str) -> int:
        uname = str(username or "").strip().lower()
        removed = 0
        with self._lock:
            keys = [k for k, v in self._sessions.items() if v["username"] == uname]
            for k in keys:
                self._sessions.pop(k, None)
                removed += 1
        return removed

    def compute_distributed_delay(self, user_fail_count: int) -> float:
        """Progressive backoff slowing distributed guessing WITHOUT locking out valid logins (FIX 4)."""
        if user_fail_count < DISTRIBUTED_BACKOFF_THRESHOLD:
            return 0.0
        extra = (user_fail_count - DISTRIBUTED_BACKOFF_THRESHOLD + 1) * 0.25
        return min(DISTRIBUTED_BACKOFF_MAX_SEC, extra)

    def login(self, username: str, password: str, client_ip: str = "local") -> Tuple[Optional[Dict[str, Any]], int, str]:
        uname = str(username or "").strip().lower()[:64]
        pair_cnt, ip_cnt, user_cnt = auth_store.get_failure_counts(client_ip, uname)

        # Keep hard limits ONLY per (ip, user) and per-ip (spray protection) — NO username-wide hard lockout (FIX 4)
        if pair_cnt >= LOCKOUT_PAIR_PER_MIN:
            return None, 429, "Too many failed login attempts. Retry after 60 seconds."
        if ip_cnt >= LOCKOUT_IP_PER_MIN:
            return None, 429, "Too many failed login attempts from this IP. Retry after 60 seconds."

        delay = self.compute_distributed_delay(user_cnt)
        if delay > 0.0:
            self._sleep_fn(delay)

        if auth_store.count_active_users() == 0:
            self.log_anon_audit(client_ip, uname or "unknown", "unauthenticated", "login", "DENIED", "No accounts configured")
            return None, 503, "Authentication accounts are not configured on this server."

        rec = auth_store.get_user(uname)
        if not rec or not rec.get("active", True):
            _verify_password_hash(password, _DUMMY_HASH)
            auth_store.record_failed_login(client_ip, uname or "unknown")
            self.log_anon_audit(client_ip, uname or "unknown", "unauthenticated", "login", "DENIED", "Invalid credentials")
            return None, 401, "Invalid username or password."

        valid, needs_rehash = _verify_password_hash(password, rec["password_hash"])
        if not valid:
            auth_store.record_failed_login(client_ip, uname)
            self.log_anon_audit(client_ip, uname, "unauthenticated", "login", "DENIED", "Invalid credentials")
            return None, 401, "Invalid username or password."

        if needs_rehash:
            try:
                new_hash = _hash_password_string(password, require_argon2=auth_store.is_postgres)
                auth_store.update_password_hash(uname, new_hash, invalidate_sessions=False)
            except Exception:
                logger.warning("Password hash upgrade deferred for '%s'.", uname)

        auth_store.clear_pair_failures(client_ip, uname)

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
            "issued_at": now_ts,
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
            uname = sess["username"]
            issued_at = float(sess.get("issued_at", 0.0))

        # Verify user has not been disabled or password-reset since session issuance (FIX 7)
        user_rec = auth_store.get_user(uname)
        if not user_rec or not user_rec.get("active", True) or issued_at < float(user_rec.get("session_invalid_before", 0.0)):
            with self._lock:
                self._sessions.pop(token, None)
            return None

        with self._lock:
            sess = self._sessions.get(token)
            if not sess:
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
        """Authenticated audit chain ONLY (never evicted by anonymous events)."""
        insert_chained_audit(now_24h(), actor, role, action, outcome, details, is_anon=False)

    def log_anon_audit(
        self,
        client_ip: str,
        actor: str,
        role: str,
        action: str,
        outcome: str,
        details: str = "",
        target: str = "",
    ) -> bool:
        """Throttled anonymous/unauthenticated audit chain (separate hash chain & row cap)."""
        if not allow_anonymous_audit(client_ip, action, target):
            return False
        insert_chained_audit(now_24h(), actor, role, action, outcome, details, is_anon=True, client_ip=client_ip)
        return True

    def get_audit_log(self, limit: int = 40, chain: str = "all") -> List[Dict[str, Any]]:
        return auth_store.get_audit_log(limit=limit, chain=chain)


auth_service = AuthService()
