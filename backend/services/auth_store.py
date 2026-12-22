"""
Dual-backend Auth & Dual-Chain Audit Store (PostgreSQL when DATABASE_URL is set, else SQLite).

Security guarantees (FIX 3 & FIX 7):
- Demo wallets, transactions, and alerts stay in SQLite (data/bitcoin.db).
- Accounts (`users`), `login_attempts`, and BOTH audit chains (`model_audit_log` for
  authenticated events, `anon_audit_log` for anonymous/unauthenticated events) live in
  Postgres when DATABASE_URL is set, or SQLite locally when unset.
- Postgres connections ALWAYS require TLS (sslmode=require unless PG_SSLMODE overrides
  for a local disposable test server) and use parameterized queries + advisory transaction
  locks for concurrency-safe hash-chain appends (never BEGIN IMMEDIATE on Postgres).
- Production FAILS CLOSED if DATABASE_URL is set and unreachable.
- Never prints or logs DATABASE_URL, passwords, or password hashes.
"""
from __future__ import annotations

import hashlib
import logging
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.services.database import get_db_connection

logger = logging.getLogger("bitsentinel.auth_store")

GENESIS_HASH = "0" * 64
MAX_AUTH_AUDIT_ROWS = int(os.getenv("MAX_AUDIT_ROWS", "10000"))
MAX_ANON_AUDIT_ROWS = int(os.getenv("MAX_ANON_AUDIT_ROWS", "2000"))

_PG_LOCK_AUTH_AUDIT = 72401
_PG_LOCK_ANON_AUDIT = 72402


def _get_database_url() -> str:
    return os.getenv("DATABASE_URL", "").strip()


def compute_chain_hash(
    prev_hash: str,
    timestamp_24h: str,
    actor: str,
    role: str,
    action: str,
    outcome: str,
    details: str,
) -> str:
    payload = "|".join([
        prev_hash or GENESIS_HASH,
        timestamp_24h,
        actor,
        role,
        action,
        outcome,
        details or "",
    ]).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class AuthStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._initialized_key: Optional[Tuple[str, str]] = None

    @property
    def is_postgres(self) -> bool:
        return bool(_get_database_url())

    def _pg_connect(self):
        dsn = _get_database_url()
        if not dsn:
            raise RuntimeError("DATABASE_URL is not configured.")
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError("Postgres driver psycopg is not installed.") from exc
        sslmode = os.getenv("PG_SSLMODE", "require").strip() or "require"
        try:
            conn = psycopg.connect(dsn, sslmode=sslmode, connect_timeout=8, row_factory=dict_row)
            return conn
        except Exception as exc:
            # Redact DSN completely so connection strings never leak into logs/errors
            raise RuntimeError(f"Unable to connect to Postgres ({type(exc).__name__}).") from None

    def _sqlite_connect(self) -> sqlite3.Connection:
        return get_db_connection()

    def ensure_initialized(self) -> None:
        dsn = _get_database_url()
        key = ("pg", hashlib.sha256(dsn.encode("utf-8")).hexdigest()[:12]) if dsn else ("sqlite", "local")
        with self._lock:
            if self._initialized_key == key:
                return
            if dsn:
                self._init_postgres()
            else:
                self._init_sqlite()
            self._initialized_key = key

    def reset_init_cache(self) -> None:
        with self._lock:
            self._initialized_key = None

    def _init_postgres(self) -> None:
        conn = self._pg_connect()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        username TEXT PRIMARY KEY,
                        password_hash TEXT NOT NULL,
                        role TEXT NOT NULL,
                        active BOOLEAN NOT NULL DEFAULT TRUE,
                        created_at TEXT NOT NULL,
                        session_invalid_before DOUBLE PRECISION NOT NULL DEFAULT 0
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS login_attempts (
                        id BIGSERIAL PRIMARY KEY,
                        ts_epoch DOUBLE PRECISION NOT NULL,
                        client_ip TEXT NOT NULL,
                        username TEXT NOT NULL
                    )
                    """
                )
                cur.execute("CREATE INDEX IF NOT EXISTS idx_login_attempts_ts ON login_attempts(ts_epoch)")
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS model_audit_log (
                        id BIGSERIAL PRIMARY KEY,
                        timestamp_24h TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        role TEXT NOT NULL,
                        action TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        details TEXT,
                        prev_hash TEXT NOT NULL DEFAULT '',
                        entry_hash TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS anon_audit_log (
                        id BIGSERIAL PRIMARY KEY,
                        timestamp_24h TEXT NOT NULL,
                        client_ip TEXT NOT NULL DEFAULT '',
                        actor TEXT NOT NULL,
                        role TEXT NOT NULL,
                        action TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        details TEXT,
                        prev_hash TEXT NOT NULL DEFAULT '',
                        entry_hash TEXT NOT NULL DEFAULT ''
                    )
                    """
                )
            conn.commit()
        finally:
            conn.close()

    def _init_sqlite(self) -> None:
        conn = self._sqlite_connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    session_invalid_before REAL NOT NULL DEFAULT 0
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
            conn.execute("CREATE INDEX IF NOT EXISTS idx_login_attempts_ts ON login_attempts(ts_epoch)")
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
            cols = {r[1] for r in conn.execute("PRAGMA table_info(model_audit_log)").fetchall()}
            if "prev_hash" not in cols:
                conn.execute("ALTER TABLE model_audit_log ADD COLUMN prev_hash TEXT DEFAULT ''")
            if "entry_hash" not in cols:
                conn.execute("ALTER TABLE model_audit_log ADD COLUMN entry_hash TEXT DEFAULT ''")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS anon_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_24h TEXT NOT NULL,
                    client_ip TEXT NOT NULL DEFAULT '',
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details TEXT,
                    prev_hash TEXT NOT NULL DEFAULT '',
                    entry_hash TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_anon_audit_ip_action ON anon_audit_log(client_ip, action)")

            # Safe one-time migration: copy legacy unauthenticated rows into anon_audit_log
            # without deleting any row from the middle of model_audit_log (FIX 3).
            anon_cnt = conn.execute("SELECT COUNT(*) FROM anon_audit_log").fetchone()[0]
            if anon_cnt == 0:
                legacy_unauth = conn.execute(
                    """
                    SELECT timestamp_24h, actor, role, action, outcome, COALESCE(details, '')
                    FROM model_audit_log
                    WHERE actor IN ('anonymous', 'public_readonly') OR role = 'unauthenticated'
                    ORDER BY id ASC
                    """
                ).fetchall()
                prev = GENESIS_HASH
                for r in legacy_unauth:
                    ts, actor, role, action, outcome, details = r[0], r[1], r[2], r[3], r[4], r[5]
                    eh = compute_chain_hash(prev, ts, actor, role, action, outcome, details)
                    conn.execute(
                        """
                        INSERT INTO anon_audit_log (timestamp_24h, client_ip, actor, role, action, outcome, details, prev_hash, entry_hash)
                        VALUES (?, '', ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (ts, actor, role, action, outcome, details, prev, eh),
                    )
                    prev = eh
            conn.commit()
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Users CRUD (seeded only if missing; never rebuilt per request)
    # ------------------------------------------------------------------
    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        self.ensure_initialized()
        uname = str(username or "").strip().lower()
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT username, password_hash, role, active, created_at, session_invalid_before FROM users WHERE username = %s",
                        (uname,),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None
            finally:
                conn.close()
        conn = self._sqlite_connect()
        try:
            row = conn.execute(
                "SELECT username, password_hash, role, active, created_at, session_invalid_before FROM users WHERE username = ?",
                (uname,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["active"] = bool(d["active"])
            return d
        finally:
            conn.close()

    def count_active_users(self) -> int:
        self.ensure_initialized()
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT COUNT(*) AS cnt FROM users WHERE active = TRUE")
                    return int(cur.fetchone()["cnt"])
            finally:
                conn.close()
        conn = self._sqlite_connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM users WHERE active = 1").fetchone()[0])
        finally:
            conn.close()

    def seed_user_if_missing(self, username: str, password_hash: str, role: str, created_at: str) -> bool:
        """Insert user ONLY if username does not already exist (returns True if inserted)."""
        if self.is_postgres and not password_hash.startswith("$argon2id$"):
            raise ValueError("Postgres user store accepts Argon2id hashes only.")
        self.ensure_initialized()
        uname = str(username or "").strip().lower()
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO users (username, password_hash, role, active, created_at, session_invalid_before)
                        VALUES (%s, %s, %s, TRUE, %s, 0)
                        ON CONFLICT (username) DO NOTHING
                        """,
                        (uname, password_hash, role, created_at),
                    )
                    inserted = cur.rowcount > 0
                conn.commit()
                return inserted
            finally:
                conn.close()
        conn = self._sqlite_connect()
        try:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO users (username, password_hash, role, active, created_at, session_invalid_before)
                VALUES (?, ?, ?, 1, ?, 0)
                """,
                (uname, password_hash, role, created_at),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def update_password_hash(self, username: str, new_hash: str, invalidate_sessions: bool = False) -> bool:
        if self.is_postgres and not new_hash.startswith("$argon2id$"):
            raise ValueError("Postgres user store accepts Argon2id hashes only.")
        self.ensure_initialized()
        uname = str(username or "").strip().lower()
        inv_ts = time.time() if invalidate_sessions else None
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    if inv_ts is not None:
                        cur.execute(
                            "UPDATE users SET password_hash = %s, session_invalid_before = %s WHERE username = %s",
                            (new_hash, inv_ts, uname),
                        )
                    else:
                        cur.execute("UPDATE users SET password_hash = %s WHERE username = %s", (new_hash, uname))
                    ok = cur.rowcount > 0
                conn.commit()
                return ok
            finally:
                conn.close()
        conn = self._sqlite_connect()
        try:
            if inv_ts is not None:
                cur = conn.execute(
                    "UPDATE users SET password_hash = ?, session_invalid_before = ? WHERE username = ?",
                    (new_hash, inv_ts, uname),
                )
            else:
                cur = conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (new_hash, uname))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def set_user_active(self, username: str, active: bool) -> bool:
        self.ensure_initialized()
        uname = str(username or "").strip().lower()
        inv_ts = time.time() if not active else 0.0
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    if not active:
                        cur.execute(
                            "UPDATE users SET active = FALSE, session_invalid_before = %s WHERE username = %s",
                            (inv_ts, uname),
                        )
                    else:
                        cur.execute("UPDATE users SET active = TRUE WHERE username = %s", (uname,))
                    ok = cur.rowcount > 0
                conn.commit()
                return ok
            finally:
                conn.close()
        conn = self._sqlite_connect()
        try:
            if not active:
                cur = conn.execute(
                    "UPDATE users SET active = 0, session_invalid_before = ? WHERE username = ?",
                    (inv_ts, uname),
                )
            else:
                cur = conn.execute("UPDATE users SET active = 1 WHERE username = ?", (uname,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Persistent login attempts (FIX 4: pair + ip hard caps, user count for backoff only)
    # ------------------------------------------------------------------
    def get_failure_counts(self, client_ip: str, username: str) -> Tuple[int, int, int]:
        self.ensure_initialized()
        now_ts = time.time()
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM login_attempts WHERE ts_epoch < %s", (now_ts - 900.0,))
                    cur.execute(
                        "SELECT COUNT(*) AS cnt FROM login_attempts WHERE client_ip = %s AND username = %s AND ts_epoch >= %s",
                        (client_ip, username, now_ts - 60.0),
                    )
                    pair_cnt = int(cur.fetchone()["cnt"])
                    cur.execute(
                        "SELECT COUNT(*) AS cnt FROM login_attempts WHERE client_ip = %s AND ts_epoch >= %s",
                        (client_ip, now_ts - 60.0),
                    )
                    ip_cnt = int(cur.fetchone()["cnt"])
                    cur.execute(
                        "SELECT COUNT(*) AS cnt FROM login_attempts WHERE username = %s AND ts_epoch >= %s",
                        (username, now_ts - 900.0),
                    )
                    user_cnt = int(cur.fetchone()["cnt"])
                conn.commit()
                return pair_cnt, ip_cnt, user_cnt
            finally:
                conn.close()
        conn = self._sqlite_connect()
        try:
            conn.execute("DELETE FROM login_attempts WHERE ts_epoch < ?", (now_ts - 900.0,))
            pair_cnt = int(conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE client_ip = ? AND username = ? AND ts_epoch >= ?",
                (client_ip, username, now_ts - 60.0),
            ).fetchone()[0])
            ip_cnt = int(conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE client_ip = ? AND ts_epoch >= ?",
                (client_ip, now_ts - 60.0),
            ).fetchone()[0])
            user_cnt = int(conn.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND ts_epoch >= ?",
                (username, now_ts - 900.0),
            ).fetchone()[0])
            conn.commit()
            return pair_cnt, ip_cnt, user_cnt
        finally:
            conn.close()

    def record_failed_login(self, client_ip: str, username: str) -> None:
        self.ensure_initialized()
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO login_attempts (ts_epoch, client_ip, username) VALUES (%s, %s, %s)",
                        (time.time(), str(client_ip)[:45], str(username)[:64]),
                    )
                conn.commit()
            finally:
                conn.close()
            return
        conn = self._sqlite_connect()
        try:
            conn.execute(
                "INSERT INTO login_attempts (ts_epoch, client_ip, username) VALUES (?, ?, ?)",
                (time.time(), str(client_ip)[:45], str(username)[:64]),
            )
            conn.commit()
        finally:
            conn.close()

    def clear_pair_failures(self, client_ip: str, username: str) -> None:
        self.ensure_initialized()
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM login_attempts WHERE client_ip = %s AND username = %s",
                        (str(client_ip)[:45], str(username)[:64]),
                    )
                conn.commit()
            finally:
                conn.close()
            return
        conn = self._sqlite_connect()
        try:
            conn.execute(
                "DELETE FROM login_attempts WHERE client_ip = ? AND username = ?",
                (str(client_ip)[:45], str(username)[:64]),
            )
            conn.commit()
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Dual separate hash-chained audit logs (FIX 3 & FIX 7)
    # - model_audit_log: authenticated events ONLY
    # - anon_audit_log: anonymous / unauthenticated events ONLY
    # Pruning deletes ONLY the oldest contiguous prefix, NEVER middle rows.
    # ------------------------------------------------------------------
    def insert_audit(
        self,
        *,
        is_anon: bool,
        timestamp_24h: str,
        actor: str,
        role: str,
        action: str,
        outcome: str,
        details: str = "",
        client_ip: str = "",
    ) -> str:
        self.ensure_initialized()
        table = "anon_audit_log" if is_anon else "model_audit_log"
        max_rows = MAX_ANON_AUDIT_ROWS if is_anon else MAX_AUTH_AUDIT_ROWS
        adv_lock = _PG_LOCK_ANON_AUDIT if is_anon else _PG_LOCK_AUTH_AUDIT

        actor_s = str(actor)[:64]
        role_s = str(role)[:32]
        action_s = str(action)[:64]
        outcome_s = str(outcome)[:16]
        details_s = str(details)[:280]
        ip_s = str(client_ip)[:45]

        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_xact_lock(%s)", (adv_lock,))
                    cur.execute(f"SELECT entry_hash FROM {table} WHERE entry_hash != '' ORDER BY id DESC LIMIT 1")
                    row = cur.fetchone()
                    prev_hash = row["entry_hash"] if row and row["entry_hash"] else GENESIS_HASH
                    entry_hash = compute_chain_hash(prev_hash, timestamp_24h, actor_s, role_s, action_s, outcome_s, details_s)
                    if is_anon:
                        cur.execute(
                            """
                            INSERT INTO anon_audit_log (timestamp_24h, client_ip, actor, role, action, outcome, details, prev_hash, entry_hash)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (timestamp_24h, ip_s, actor_s, role_s, action_s, outcome_s, details_s, prev_hash, entry_hash),
                        )
                    else:
                        cur.execute(
                            """
                            INSERT INTO model_audit_log (timestamp_24h, actor, role, action, outcome, details, prev_hash, entry_hash)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (timestamp_24h, actor_s, role_s, action_s, outcome_s, details_s, prev_hash, entry_hash),
                        )
                    cur.execute(f"SELECT COUNT(*) AS cnt FROM {table}")
                    cnt = int(cur.fetchone()["cnt"])
                    if cnt > max_rows:
                        excess = cnt - max_rows
                        cur.execute(
                            f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} ORDER BY id ASC LIMIT %s)",
                            (excess,),
                        )
                conn.commit()
                return entry_hash
            finally:
                conn.close()

        conn = self._sqlite_connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                f"SELECT entry_hash FROM {table} WHERE entry_hash != '' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row[0] if row and row[0] else GENESIS_HASH
            entry_hash = compute_chain_hash(prev_hash, timestamp_24h, actor_s, role_s, action_s, outcome_s, details_s)
            if is_anon:
                conn.execute(
                    """
                    INSERT INTO anon_audit_log (timestamp_24h, client_ip, actor, role, action, outcome, details, prev_hash, entry_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (timestamp_24h, ip_s, actor_s, role_s, action_s, outcome_s, details_s, prev_hash, entry_hash),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO model_audit_log (timestamp_24h, actor, role, action, outcome, details, prev_hash, entry_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (timestamp_24h, actor_s, role_s, action_s, outcome_s, details_s, prev_hash, entry_hash),
                )
            cnt = int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            if cnt > max_rows:
                excess = cnt - max_rows
                conn.execute(
                    f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} ORDER BY id ASC LIMIT ?)",
                    (excess,),
                )
            conn.commit()
            return entry_hash
        finally:
            conn.close()

    def _read_chain_rows(self, table: str, chained_only: bool = False, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        self.ensure_initialized()
        where = "WHERE entry_hash != ''" if chained_only else ""
        order = "ORDER BY id ASC" if chained_only else "ORDER BY id DESC"
        lim_clause = ""
        params_pg: List[Any] = []
        params_sq: List[Any] = []
        if limit is not None:
            lim_val = max(1, min(100, int(limit)))
            lim_clause = "LIMIT %s" if self.is_postgres else "LIMIT ?"
            params_pg.append(lim_val)
            params_sq.append(lim_val)

        sql = (
            f"SELECT id, timestamp_24h, actor, role, action, outcome, details, prev_hash, entry_hash "
            f"FROM {table} {where} {order} {lim_clause}"
        )
        if self.is_postgres:
            conn = self._pg_connect()
            try:
                with conn.cursor() as cur:
                    cur.execute(sql, tuple(params_pg))
                    return [dict(r) for r in cur.fetchall()]
            finally:
                conn.close()
        conn = self._sqlite_connect()
        try:
            return [dict(r) for r in conn.execute(sql, tuple(params_sq)).fetchall()]
        finally:
            conn.close()

    def get_audit_log(self, limit: int = 40, chain: str = "all") -> List[Dict[str, Any]]:
        lim = max(1, min(100, int(limit)))
        items: List[Dict[str, Any]] = []
        if chain in ("all", "auth"):
            for r in self._read_chain_rows("model_audit_log", chained_only=False, limit=lim):
                items.append({**r, "chain": "auth"})
        if chain in ("all", "anon"):
            for r in self._read_chain_rows("anon_audit_log", chained_only=False, limit=lim):
                items.append({**r, "chain": "anon"})
        if chain == "all":
            items.sort(key=lambda x: (str(x.get("timestamp_24h", "")), int(x.get("id", 0))), reverse=True)
            items = items[:lim]
        return items

    def _verify_single_chain(self, table: str) -> Dict[str, Any]:
        rows = self._read_chain_rows(table, chained_only=True, limit=None)
        if not rows:
            return {"valid": True, "checked_rows": 0, "tampered_id": None}
        expected_prev: Optional[str] = None
        for idx, r in enumerate(rows):
            row_prev = r["prev_hash"] or GENESIS_HASH
            if idx > 0 and expected_prev is not None and row_prev != expected_prev:
                return {"valid": False, "checked_rows": idx + 1, "tampered_id": int(r["id"]), "reason": "prev_hash mismatch"}
            recomputed = compute_chain_hash(
                row_prev,
                r["timestamp_24h"],
                r["actor"],
                r["role"],
                r["action"],
                r["outcome"],
                r["details"] or "",
            )
            if recomputed != r["entry_hash"]:
                return {"valid": False, "checked_rows": idx + 1, "tampered_id": int(r["id"]), "reason": "entry_hash mismatch"}
            expected_prev = r["entry_hash"]
        return {"valid": True, "checked_rows": len(rows), "tampered_id": None}

    def verify_both_chains(self) -> Dict[str, Any]:
        auth_res = self._verify_single_chain("model_audit_log")
        anon_res = self._verify_single_chain("anon_audit_log")
        return {
            "valid": bool(auth_res["valid"] and anon_res["valid"]),
            "checked_rows": auth_res["checked_rows"] + anon_res["checked_rows"],
            "tampered_id": auth_res["tampered_id"] if not auth_res["valid"] else anon_res["tampered_id"],
            "auth_chain": auth_res,
            "anon_chain": anon_res,
        }


auth_store = AuthStore()
