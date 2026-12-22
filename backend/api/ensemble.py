"""API endpoints for AAI (Advanced AI Model Lab) + RBAC-protected model updates (ML / XML engineers only)."""
import json
import math
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path as FilePath
from typing import Optional

from fastapi import APIRouter, Header, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, Field

from backend.services.audit_integrity import retrain_mutex, verify_audit_chain
from backend.services.auth_service import (
    ALLOWED_AUDIT_VIEWER_ROLES,
    ALLOWED_MODEL_EDITOR_ROLES,
    SESSION_ABSOLUTE_TTL_SECONDS,
    SESSION_COOKIE_NAME,
    auth_service,
    get_client_ip,
    is_production,
    now_24h,
)
from ml.ensemble_engine import ensemble_engine

router = APIRouter(tags=["AAI Model & Governance"])

BASE_DIR = FilePath(__file__).resolve().parent.parent.parent
_threshold_lock = threading.Lock()


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class ThresholdUpdateRequest(BaseModel):
    thr_medium: float = Field(..., ge=0.01, le=0.98)
    thr_high: float = Field(..., ge=0.02, le=0.99)


def _require_model_engineer(request: Request, action: str) -> dict:
    sess, csrf_failed = auth_service.get_session_from_request(request, enforce_csrf=True)
    if csrf_failed:
        auth_service.log_audit(sess["username"], sess["role"], action, "DENIED", "Cross-origin cookie request rejected (CSRF 403)")
        raise HTTPException(status_code=403, detail="Cross-origin request rejected.")
    if not sess:
        auth_service.log_anon_audit(get_client_ip(request), "anonymous", "unauthenticated", action, "DENIED", "Missing or expired session (401)")
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Sign in as an ML or XML/XAI engineer to update models.",
        )
    if sess["role"] not in ALLOWED_MODEL_EDITOR_ROLES:
        auth_service.log_audit(
            sess["username"],
            sess["role"],
            action,
            "DENIED",
            "Insufficient role privilege — restricted to ML / XML engineers (403)",
        )
        raise HTTPException(
            status_code=403,
            detail="Forbidden: only ML or XML/XAI engineers are permitted to update or retrain models.",
        )
    return sess


@router.post("/auth/login")
def login(payload: LoginRequest, request: Request, response: Response):
    client_ip = get_client_ip(request)
    sess, code, msg = auth_service.login(payload.username, payload.password, client_ip=client_ip)
    if code != 200:
        raise HTTPException(status_code=code, detail=msg)
    is_https = (
        is_production()
        or request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sess["token"],
        max_age=SESSION_ABSOLUTE_TTL_SECONDS,
        httponly=True,
        secure=is_https,
        samesite="strict",
        path="/",
    )
    return sess


@router.post("/auth/logout")
def logout(request: Request, response: Response, authorization: Optional[str] = Header(None)):
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    auth_service.logout(authorization, cookie_token=cookie_tok)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/", samesite="strict")
    return {"logged_out": True}


@router.get("/auth/me")
def get_me(request: Request):
    sess, _ = auth_service.get_session_from_request(request, enforce_csrf=False)
    if not sess:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    return sess


@router.get("/model/status")
def get_model_status():
    return ensemble_engine.get_status()


@router.get("/model/audit-log")
def get_model_audit_log(
    request: Request,
    limit: int = Query(30, ge=1, le=100),
    chain: str = Query("all", pattern="^(all|auth|anon)$"),
):
    sess, _ = auth_service.get_session_from_request(request, enforce_csrf=False)
    if not sess:
        raise HTTPException(
            status_code=401,
            detail="Authentication required to view governance audit logs.",
        )
    if sess["role"] not in ALLOWED_AUDIT_VIEWER_ROLES:
        auth_service.log_audit(
            sess["username"],
            sess["role"],
            "view_audit_log",
            "DENIED",
            "Read-only viewer role cannot access audit log (403)",
        )
        raise HTTPException(
            status_code=403,
            detail="Forbidden: audit logs require Analyst, ML/XML Engineer, or Admin role.",
        )
    return {"items": auth_service.get_audit_log(limit=limit, chain=chain), "chain": chain}


@router.get("/model/audit-log/verify")
def verify_model_audit_log(request: Request):
    sess, _ = auth_service.get_session_from_request(request, enforce_csrf=False)
    if not sess:
        raise HTTPException(status_code=401, detail="Authentication required.")
    if sess["role"] not in ALLOWED_MODEL_EDITOR_ROLES:
        raise HTTPException(status_code=403, detail="Forbidden: restricted to Admin / ML / XML engineers.")
    return verify_audit_chain()


@router.post("/model/thresholds")
def update_model_thresholds(
    payload: ThresholdUpdateRequest,
    request: Request,
):
    sess = _require_model_engineer(request, "update_thresholds")
    if not (math.isfinite(payload.thr_medium) and math.isfinite(payload.thr_high)):
        raise HTTPException(status_code=400, detail="Thresholds must be finite numbers.")
    if payload.thr_medium >= payload.thr_high:
        raise HTTPException(status_code=400, detail="thr_medium must be strictly less than thr_high.")
    if not ensemble_engine.ensure_loaded() or ensemble_engine.model_dir is None:
        raise HTTPException(status_code=503, detail="AAI model ensemble is unavailable.")

    ts = now_24h()
    overrides = {
        "thr_medium": round(float(payload.thr_medium), 4),
        "thr_high": round(float(payload.thr_high), 4),
        "updated_by": sess["username"],
        "role": sess["role"],
        "updated_at_24h": ts,
    }
    ov_path = ensemble_engine.model_dir / "threshold_overrides.json"
    serialized = json.dumps(overrides, indent=2, allow_nan=False)
    with _threshold_lock:
        fd, tmp_name = tempfile.mkstemp(dir=str(ov_path.parent), prefix=".thr_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, ov_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        # Apply live in-memory under same lock
        ensemble_engine.fusion_info["thr_medium"] = overrides["thr_medium"]
        ensemble_engine.fusion_info["thr_high"] = overrides["thr_high"]
        ensemble_engine.fusion_info["updated_by"] = sess["username"]
        ensemble_engine.fusion_info["updated_at_24h"] = ts

    auth_service.log_audit(
        sess["username"],
        sess["role"],
        "update_thresholds",
        "ALLOWED",
        f"thr_medium={overrides['thr_medium']}, thr_high={overrides['thr_high']}",
    )
    return {"updated": True, **overrides}


@router.post("/model/retrain-iforest")
def retrain_isolation_forest(request: Request):
    sess = _require_model_engineer(request, "retrain_iforest")
    if is_production() and os.getenv("ALLOW_IN_CONTAINER_RETRAIN", "").lower() != "true":
        auth_service.log_audit(
            sess["username"],
            sess["role"],
            "retrain_iforest",
            "DENIED",
            "Blocked in free-tier production to protect 512 MB RAM cap (retrain locally via ml/fix_iforest.py)",
        )
        raise HTTPException(
            status_code=409,
            detail=(
                "In-container retraining is disabled on free-tier production hosting to stay safely "
                "within the 512 MB RAM limit. Run ml/fix_iforest.py locally and push updated artifacts."
            ),
        )
    script = BASE_DIR / "ml" / "fix_iforest.py"
    if not script.exists():
        raise HTTPException(status_code=500, detail="Retraining script unavailable.")
    if not retrain_mutex.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="Model retraining is already in progress.")

    try:
        try:
            proc = subprocess.run(
                [sys.executable, str(script)],
                cwd=str(BASE_DIR),
                capture_output=True,
                text=True,
                timeout=90,
                check=True,
            )
        except subprocess.TimeoutExpired:
            auth_service.log_audit(sess["username"], sess["role"], "retrain_iforest", "FAILED", "Timed out after 90s")
            raise HTTPException(status_code=504, detail="Retraining timed out.")
        except subprocess.CalledProcessError:
            auth_service.log_audit(sess["username"], sess["role"], "retrain_iforest", "FAILED", "Retraining script error")
            raise HTTPException(status_code=500, detail="Retraining failed; check server logs.")
    finally:
        retrain_mutex.release()

    # Force clean reload of ensemble engine so new v2 metrics/scores are live
    with ensemble_engine._lock:
        ensemble_engine._loaded = False
        ensemble_engine._load_error = None
    ensemble_engine.ensure_loaded()

    metrics_path = ensemble_engine.model_dir / "iforest_v2_metrics.json" if ensemble_engine.model_dir else None
    new_metrics = json.loads(metrics_path.read_text(encoding="utf-8")) if (metrics_path and metrics_path.exists()) else {}
    test_roc = new_metrics.get("test", {}).get("roc_auc")
    auth_service.log_audit(
        sess["username"],
        sess["role"],
        "retrain_iforest",
        "ALLOWED",
        f"Retrained IForest v2 (Test ROC-AUC={test_roc:.4f})" if isinstance(test_roc, float) else "Retrained IForest v2",
    )
    return {
        "retrained": True,
        "triggered_by": sess["username"],
        "role": sess["role"],
        "timestamp_24h": now_24h(),
        "metrics": new_metrics,
        "log_tail": proc.stdout.strip().splitlines()[-4:],
    }


@router.get("/model/replay/summary")
def get_replay_summary():
    return ensemble_engine.get_replay_summary()


@router.get("/model/replay/top")
def get_replay_top(
    limit: int = Query(20, ge=1, le=100),
    step: Optional[int] = Query(None, ge=30, le=49),
    label: Optional[str] = Query(None, pattern="^(all|illicit|licit|unknown|All|Illicit|Licit|Unknown)$"),
):
    lbl = None if (label is None or label.lower() == "all") else label.lower()
    items = ensemble_engine.get_top_transactions(limit=limit, step=step, label=lbl)
    return {
        "count": len(items),
        "step_filter": step,
        "label_filter": lbl or "all",
        "items": items,
    }


@router.get("/model/replay/tx/{tx_id}")
def inspect_replay_tx(
    tx_id: str = Path(..., pattern=r"^\d{1,18}$"),
    hops: int = Query(1, ge=1, le=2),
):
    result = ensemble_engine.inspect_transaction(int(tx_id), hops=hops)
    if result is None:
        raise HTTPException(status_code=404, detail="Transaction ID not found in AAI replay bundle.")
    return result
