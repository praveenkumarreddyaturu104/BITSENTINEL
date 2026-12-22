"""
Dual-chain tamper-evident audit logging, anonymous audit-flood throttling,
optional report RBAC gating, and retrain concurrency mutex (FIX 3).
"""
from __future__ import annotations

import os
import threading
import time
from typing import Any, Dict

from backend.services.auth_store import (
    GENESIS_HASH,
    MAX_ANON_AUDIT_ROWS,
    MAX_AUTH_AUDIT_ROWS,
    auth_store,
    compute_chain_hash,
)

MAX_AUDIT_ROWS = MAX_AUTH_AUDIT_ROWS
ANON_AUDIT_DEDUP_SECONDS = int(os.getenv("ANON_AUDIT_DEDUP_SECONDS", "30"))

# Non-blocking mutex guarding concurrent model retraining (SEC-B02)
retrain_mutex = threading.Lock()

_anon_lock = threading.Lock()
_anon_recent: Dict[str, float] = {}


def require_auth_for_reports() -> bool:
    return os.getenv("REQUIRE_AUTH_FOR_REPORTS", "false").lower() == "true"


def allow_anonymous_audit(client_ip: str, action: str, target: str = "") -> bool:
    """Throttle anonymous/unauthenticated audit events per IP and action (FIX 3)."""
    now = time.monotonic()
    key = f"{client_ip}:{action}:{target}" if target else f"{client_ip}:{action}"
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
    auth_store.ensure_initialized()


def compute_entry_hash(
    prev_hash: str,
    timestamp_24h: str,
    actor: str,
    role: str,
    action: str,
    outcome: str,
    details: str,
) -> str:
    return compute_chain_hash(prev_hash, timestamp_24h, actor, role, action, outcome, details)


def insert_chained_audit(
    timestamp_24h: str,
    actor: str,
    role: str,
    action: str,
    outcome: str,
    details: str = "",
    *,
    is_anon: bool = False,
    client_ip: str = "",
) -> str:
    return auth_store.insert_audit(
        is_anon=is_anon,
        timestamp_24h=timestamp_24h,
        actor=actor,
        role=role,
        action=action,
        outcome=outcome,
        details=details,
        client_ip=client_ip,
    )


def verify_audit_chain() -> Dict[str, Any]:
    return auth_store.verify_both_chains()


__all__ = [
    "ANON_AUDIT_DEDUP_SECONDS",
    "GENESIS_HASH",
    "MAX_ANON_AUDIT_ROWS",
    "MAX_AUDIT_ROWS",
    "allow_anonymous_audit",
    "compute_entry_hash",
    "ensure_audit_chain_columns",
    "insert_chained_audit",
    "retrain_mutex",
    "require_auth_for_reports",
    "verify_audit_chain",
]
