"""
Tamper-evident audit log chaining, anonymous audit-flood throttling,
optional report RBAC gating, and retrain concurrency mutex (SEC-B01, SEC-B02, SEC-D03).
"""
from __future__ import annotations

import hashlib
import os
import threading
import time
from typing import Any, Dict, Tuple

from backend.services.database import get_db_connection

MAX_AUDIT_ROWS = int(os.getenv("MAX_AUDIT_ROWS", "10000"))
ANON_AUDIT_DEDUP_SECONDS = int(os.getenv("ANON_AUDIT_DEDUP_SECONDS", "30"))
GENESIS_HASH = "0" * 64

# Non-blocking mutex guarding concurrent model retraining (SEC-B02)
retrain_mutex = threading.Lock()

_anon_lock = threading.Lock()
_anon_recent: Dict[str, float] = {}


def require_auth_for_reports() -> bool:
    return os.getenv("REQUIRE_AUTH_FOR_REPORTS", "false").lower() == "true"


def allow_anonymous_audit(client_ip: str, action: str, target: str) -> bool:
    """Rate-limit anonymous read audit entries to prevent SQLite flooding (SEC-B01)."""
    now = time.monotonic()
    key = f"{client_ip}:{action}:{target}"
    with _anon_lock:
        if len(_anon_recent) > 2048:
            cutoff = now - ANON_AUDIT_DEDUP_SECONDS
            stale = [k for k, ts in _anon_recent.items() if ts < cutoff]
            for k in stale:
                _anon_recent.pop(k, None)
        last = _anon_recent.get(key)
        if last is not None and (now - last) < ANON_AUDIT_DEDUP_SECONDS:
            return False
        _anon_recent[key] = now
        return True


def ensure_audit_chain_columns() -> None:
    """Migration-safe addition of prev_hash & entry_hash columns on model_audit_log."""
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
        cols = {r[1] for r in conn.execute("PRAGMA table_info(model_audit_log)").fetchall()}
        if "prev_hash" not in cols:
            conn.execute("ALTER TABLE model_audit_log ADD COLUMN prev_hash TEXT DEFAULT ''")
        if "entry_hash" not in cols:
            conn.execute("ALTER TABLE model_audit_log ADD COLUMN entry_hash TEXT DEFAULT ''")
        conn.commit()
    finally:
        conn.close()


def compute_entry_hash(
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


def insert_chained_audit(
    timestamp_24h: str,
    actor: str,
    role: str,
    action: str,
    outcome: str,
    details: str = "",
) -> str:
    """Insert a SHA-256 hash-chained audit entry and prune excess oldest entries."""
    ensure_audit_chain_columns()
    actor_s = str(actor)[:64]
    role_s = str(role)[:32]
    action_s = str(action)[:64]
    outcome_s = str(outcome)[:16]
    details_s = str(details)[:280]

    conn = get_db_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT entry_hash FROM model_audit_log WHERE entry_hash != '' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = row[0] if row and row[0] else GENESIS_HASH
        entry_hash = compute_entry_hash(prev_hash, timestamp_24h, actor_s, role_s, action_s, outcome_s, details_s)
        conn.execute(
            """
            INSERT INTO model_audit_log (timestamp_24h, actor, role, action, outcome, details, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp_24h, actor_s, role_s, action_s, outcome_s, details_s, prev_hash, entry_hash),
        )
        # Bound audit table size to prevent unbounded SQLite growth (SEC-D03)
        cnt = conn.execute("SELECT COUNT(*) FROM model_audit_log").fetchone()[0]
        if cnt > MAX_AUDIT_ROWS:
            excess = cnt - MAX_AUDIT_ROWS
            conn.execute(
                "DELETE FROM model_audit_log WHERE id IN (SELECT id FROM model_audit_log ORDER BY id ASC LIMIT ?)",
                (excess,),
            )
        conn.commit()
        return entry_hash
    finally:
        conn.close()


def verify_audit_chain() -> Dict[str, Any]:
    """Verify hash-chain integrity across chained audit entries (skips pre-migration rows without entry_hash)."""
    ensure_audit_chain_columns()
    conn = get_db_connection()
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp_24h, actor, role, action, outcome, details, prev_hash, entry_hash
            FROM model_audit_log
            WHERE entry_hash != ''
            ORDER BY id ASC
            """
        ).fetchall()
    finally:
        conn.close()

    if not rows:
        return {"valid": True, "checked_rows": 0, "tampered_id": None}

    expected_prev: str | None = None
    for idx, r in enumerate(rows):
        row_prev = r["prev_hash"] or GENESIS_HASH
        # First chained row after rotation/migration anchors the chain
        if idx > 0 and expected_prev is not None and row_prev != expected_prev:
            return {"valid": False, "checked_rows": idx + 1, "tampered_id": int(r["id"]), "reason": "prev_hash mismatch"}
        recomputed = compute_entry_hash(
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
