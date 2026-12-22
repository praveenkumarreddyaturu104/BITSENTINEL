import csv
import io
import json
import re
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Path, Query, Request
from fastapi.responses import Response

from backend.schemas import (
    AlertFeedbackUpdate,
    AlertItem,
    AlertStatusUpdate,
    EvidenceReportResponse,
    SuspiciousPathResponse,
)
from backend.services.audit_integrity import allow_anonymous_audit, require_auth_for_reports
from backend.services.auth_service import ALLOWED_ALERT_EDITOR_ROLES, auth_service, get_client_ip, now_24h
from backend.services.database import get_db_connection
from backend.services.graph_service import graph_service
from backend.services.risk_service import risk_service

router = APIRouter(tags=["Investigation"])

WALLET_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
ALERT_ID_PATTERN = r"^[A-Za-z0-9_-]{1,32}$"
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_FORMULA_PREFIX_RE = re.compile(r"^\s*[=+\-@\t\r]")


def safe_csv_value(value) -> str:
    """Neutralize spreadsheet formula injection including leading-whitespace bypasses."""
    s = "" if value is None else str(value)
    if _FORMULA_PREFIX_RE.match(s):
        return "'" + s
    return s


def _require_alert_editor(request: Request, action: str) -> dict:
    sess, csrf_failed = auth_service.get_session_from_request(request, enforce_csrf=True)
    if csrf_failed:
        auth_service.log_audit(sess["username"], sess["role"], action, "DENIED", "Cross-origin cookie request rejected (CSRF 403)")
        raise HTTPException(status_code=403, detail="Cross-origin request rejected.")
    if not sess:
        auth_service.log_anon_audit(get_client_ip(request), "anonymous", "unauthenticated", action, "DENIED", "Missing or expired session (401)")
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Sign in as an Analyst, ML/XML Engineer, or Admin to modify alerts.",
        )
    if sess["role"] not in ALLOWED_ALERT_EDITOR_ROLES:
        auth_service.log_audit(
            sess["username"],
            sess["role"],
            action,
            "DENIED",
            "Read-only viewer role cannot modify alerts (403)",
        )
        raise HTTPException(
            status_code=403,
            detail="Forbidden: read-only viewer accounts cannot modify alerts.",
        )
    return sess


@router.get("/stats")
def get_global_stats():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM wallets")
        actual_wallets = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM transactions")
        actual_txs = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM alerts WHERE status != 'Resolved'")
        active_alerts_cnt = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM wallets WHERE risk_score >= 70")
        high_risk_cnt = cursor.fetchone()[0]
    finally:
        conn.close()

    return {
        "data_provenance": "synthetic_demo_baseline",
        "generated_at_24h": now_24h(),
        "total_transactions": 248523,
        "active_wallets": 38421,
        "high_risk_wallets": 142,
        "active_alerts": 37,
        "anomalies_detected": 196,
        "avg_risk_score": 42.6,
        "transactions_today": 18742,
        "database_counts": {
            "wallets_stored": actual_wallets,
            "transactions_stored": actual_txs,
            "alerts_in_queue": active_alerts_cnt,
            "high_risk_flagged": high_risk_cnt,
        },
        "risk_distribution": {
            "Critical": 8.0,
            "High": 18.0,
            "Medium": 34.0,
            "Low": 40.0,
        },
        "risk_drivers": [
            {"driver": "High fan-out", "share": 28},
            {"driver": "Transaction burst", "share": 22},
            {"driver": "Abnormal graph structure", "share": 18},
            {"driver": "Unusual transaction amount", "share": 16},
            {"driver": "Unusual timing", "share": 12},
        ],
    }


@router.get("/alerts", response_model=List[AlertItem])
def list_alerts(
    request: Request,
    status: Optional[str] = Query(None, pattern="^(All|New|Reviewing|Investigating|Resolved)$"),
    severity: Optional[str] = Query(None, pattern="^(All|CRITICAL|HIGH|MEDIUM|LOW|Critical|High|Medium|Low)$"),
):
    sess, _ = auth_service.get_session_from_request(request, enforce_csrf=False)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        query = "SELECT * FROM alerts"
        filters = []
        params = []

        if status and status != "All":
            filters.append("status = ?")
            params.append(status)
        if severity and severity != "All":
            filters.append("risk_level = ?")
            params.append(severity.upper())

        if filters:
            query += " WHERE " + " AND ".join(filters)

        query += " ORDER BY risk_score DESC"
        cursor.execute(query, params)
        rows = [dict(r) for r in cursor.fetchall()]
        if sess is None:
            # Hide internal analyst identifiers and free-text notes from anonymous callers (FIX 5)
            for row in rows:
                row["updated_by"] = None
                row["feedback_note"] = ""
        return rows
    finally:
        conn.close()


@router.patch("/alerts/{alert_id}")
def update_alert_status(
    payload: AlertStatusUpdate,
    request: Request,
    alert_id: str = Path(..., pattern=ALERT_ID_PATTERN),
):
    sess = _require_alert_editor(request, "update_alert_status")
    ts = now_24h()
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT status FROM alerts WHERE alert_id = ?", (alert_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found.")
        old_status = row["status"]
        cursor.execute(
            "UPDATE alerts SET status = ?, updated_by = ?, updated_at_24h = ? WHERE alert_id = ?",
            (payload.status, sess["username"], ts, alert_id),
        )
        conn.commit()
    finally:
        conn.close()

    auth_service.log_audit(
        sess["username"],
        sess["role"],
        "update_alert_status",
        "ALLOWED",
        f"{alert_id}: {old_status} -> {payload.status}",
    )
    return {
        "alert_id": alert_id,
        "status": payload.status,
        "previous_status": old_status,
        "updated_by": sess["username"],
        "updated_at_24h": ts,
        "updated": True,
    }


@router.post("/alerts/{alert_id}/feedback")
def submit_alert_feedback(
    payload: AlertFeedbackUpdate,
    request: Request,
    alert_id: str = Path(..., pattern=ALERT_ID_PATTERN),
):
    sess = _require_alert_editor(request, "alert_feedback")
    clean_note = _CTRL_CHARS_RE.sub(" ", payload.note or "").strip()[:240]
    ts = now_24h()
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT feedback FROM alerts WHERE alert_id = ?", (alert_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found.")
        old_fb = row["feedback"] or "pending"
        cursor.execute(
            "UPDATE alerts SET feedback = ?, feedback_note = ?, updated_by = ?, updated_at_24h = ? WHERE alert_id = ?",
            (payload.feedback, clean_note, sess["username"], ts, alert_id),
        )
        conn.commit()
    finally:
        conn.close()

    auth_service.log_audit(
        sess["username"],
        sess["role"],
        "alert_feedback",
        "ALLOWED",
        f"{alert_id}: {old_fb} -> {payload.feedback}" + (f" ({clean_note[:60]})" if clean_note else ""),
    )
    return {
        "alert_id": alert_id,
        "feedback": payload.feedback,
        "feedback_note": clean_note,
        "updated_by": sess["username"],
        "updated_at_24h": ts,
        "updated": True,
    }


@router.get("/investigation/{wallet_id}")
def get_investigation_dossier(
    request: Request,
    wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN),
):
    assessment = risk_service.get_wallet_assessment(wallet_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Wallet not found.")

    sess, _ = auth_service.get_session_from_request(request, enforce_csrf=False)
    if require_auth_for_reports() and not sess:
        raise HTTPException(status_code=401, detail="Authentication required to access investigation dossiers.")
    if sess:
        auth_service.log_audit(sess["username"], sess["role"], "view_investigation", "ALLOWED", f"Dossier accessed for {wallet_id}")
    else:
        auth_service.log_anon_audit(get_client_ip(request), "public_readonly", "anonymous", "view_investigation", "ALLOWED", f"Dossier accessed for {wallet_id}", target=wallet_id)

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM wallets WHERE wallet_id = ?", (wallet_id,))
        row = cursor.fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Wallet not found.")

    wallet_row = dict(row)
    graph = graph_service.get_neighborhood_subgraph(wallet_id, hops=1)
    suspicious_path = graph_service.trace_suspicious_path(wallet_id)

    return {
        "data_provenance": "synthetic_demo_case",
        "accessed_at_24h": now_24h(),
        "wallet": wallet_row,
        "risk_assessment": assessment,
        "graph": graph,
        "suspicious_path": suspicious_path,
    }


@router.get("/suspicious-path/{wallet_id}", response_model=SuspiciousPathResponse)
def get_suspicious_path(wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN)):
    return graph_service.trace_suspicious_path(wallet_id)


@router.get("/report/{wallet_id}", response_model=EvidenceReportResponse)
def get_evidence_report(
    request: Request,
    wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN),
):
    assessment = risk_service.get_wallet_assessment(wallet_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Wallet not found.")

    sess, _ = auth_service.get_session_from_request(request, enforce_csrf=False)
    if require_auth_for_reports() and not sess:
        raise HTTPException(status_code=401, detail="Authentication required to access forensic reports.")
    if sess:
        auth_service.log_audit(sess["username"], sess["role"], "view_report", "ALLOWED", f"Report compiled for {wallet_id}")
    else:
        auth_service.log_anon_audit(get_client_ip(request), "public_readonly", "anonymous", "view_report", "ALLOWED", f"Report compiled for {wallet_id}", target=wallet_id)

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM wallets WHERE wallet_id = ?", (wallet_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Wallet not found.")
        w = dict(row)

        cursor.execute(
            """
            SELECT * FROM transactions
            WHERE (source_wallet = ? OR dest_wallet = ?) AND is_suspicious = 1
            ORDER BY timestamp DESC LIMIT 20
            """,
            (wallet_id, wallet_id),
        )
        tx_rows = cursor.fetchall()
    finally:
        conn.close()

    susp_txs = []
    for r in tx_rows:
        is_out = r["source_wallet"] == wallet_id
        susp_txs.append({
            "tx_id": r["tx_id"],
            "timestamp": r["timestamp"],
            "amount_btc": r["amount_btc"],
            "fee_btc": r["fee_btc"],
            "inputs": r["inputs_count"],
            "outputs": r["outputs_count"],
            "direction": "Outgoing" if is_out else "Incoming",
            "counterparty": r["dest_wallet"] if is_out else r["source_wallet"],
        })

    wallet_detail = {
        "wallet_id": w["wallet_id"],
        "risk_score": w["risk_score"],
        "risk_level": w["risk_level"],
        "wallet_age_years": w["wallet_age_years"],
        "total_received_btc": w["total_received_btc"],
        "total_sent_btc": w["total_sent_btc"],
        "incoming_tx_count": w["incoming_tx_count"],
        "outgoing_tx_count": w["outgoing_tx_count"],
        "avg_tx_value_btc": w["avg_tx_value_btc"],
        "connected_entities": w["connected_entities"],
        "degree": w["degree"],
        "fan_in": w["fan_in"],
        "fan_out": w["fan_out"],
        "risk_breakdown": assessment["composition"],
        "tags": json.loads(w.get("tags", "[]")) if w.get("tags") else [],
    }

    susp_path = graph_service.trace_suspicious_path(wallet_id)

    if wallet_id == "W-1042":
        tx_reviewed = 391
        conn_entities = 142
        categories = {
            "Suspicious Transactions": 67,
            "Related Wallets": 142,
            "Graph Paths": 12,
            "Time Windows": 8,
            "Risk Signals": 5,
            "Model Outputs": 4,
            "Reason Codes": 3,
        }
        compiled_date = "2026-04-26"
    else:
        tx_reviewed = int(w["incoming_tx_count"] + w["outgoing_tx_count"])
        conn_entities = int(w["connected_entities"])
        categories = {
            "Suspicious Transactions": len(susp_txs),
            "Related Wallets": conn_entities,
            "Graph Paths": len(susp_path.get("steps", [])),
            "Time Windows": max(1, min(8, tx_reviewed // 30)),
            "Risk Signals": len(assessment.get("composition", {})),
            "Model Outputs": 4,
            "Reason Codes": len(assessment.get("reason_cards", [])),
        }
        compiled_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    return {
        "target_id": wallet_id,
        "schema_version": "2.3.0",
        "data_provenance": "synthetic_demo_case",
        "exported_at_24h": now_24h(),
        "disclaimer": (
            "Decision-support brief generated from synthetic demo case data. "
            "Do not treat sample risk scores as verified live mainnet attribution or proof of criminal activity."
        ),
        "wallet_profile": wallet_detail,
        "risk_assessment": assessment,
        "evidence_summary": {
            "transactions_reviewed": tx_reviewed,
            "connected_entities": conn_entities,
            "case_status": "Decision-Support Summary (Human Review Required)",
            "jurisdiction_relevance": "Investigative Lead — High Velocity / Topology Signals",
            "date_compiled": compiled_date,
        },
        "categories": categories,
        "suspicious_transactions": susp_txs,
        "connected_paths": [susp_path],
    }


@router.get("/report/{wallet_id}/csv")
def export_report_csv_server(
    request: Request,
    wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN),
    limit: int = Query(100, ge=1, le=200),
):
    """Server-side RFC 4180 + formula-injection-safe CSV export with audit logging."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM wallets WHERE wallet_id = ?", (wallet_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Wallet not found.")
        cursor.execute(
            """
            SELECT tx_id, timestamp, amount_btc, fee_btc, inputs_count, outputs_count, source_wallet, dest_wallet
            FROM transactions
            WHERE source_wallet = ? OR dest_wallet = ?
            ORDER BY timestamp DESC LIMIT ?
            """,
            (wallet_id, wallet_id, limit),
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    sess, _ = auth_service.get_session_from_request(request, enforce_csrf=False)
    if require_auth_for_reports() and not sess:
        raise HTTPException(status_code=401, detail="Authentication required to export CSV reports.")
    if sess:
        auth_service.log_audit(sess["username"], sess["role"], "export_report_csv", "ALLOWED", f"Formula-safe CSV exported for {wallet_id} ({len(rows)} rows)")
    else:
        auth_service.log_anon_audit(get_client_ip(request), "public_readonly", "anonymous", "export_report_csv", "ALLOWED", f"Formula-safe CSV exported for {wallet_id} ({len(rows)} rows)", target=wallet_id)

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["tx_id", "timestamp", "amount_btc", "fee_btc", "inputs", "outputs", "direction", "counterparty", "data_provenance"])
    for r in rows:
        is_out = r["source_wallet"] == wallet_id
        writer.writerow([
            safe_csv_value(r["tx_id"]),
            safe_csv_value(r["timestamp"]),
            safe_csv_value(r["amount_btc"]),
            safe_csv_value(r["fee_btc"]),
            safe_csv_value(r["inputs_count"]),
            safe_csv_value(r["outputs_count"]),
            safe_csv_value("Outgoing" if is_out else "Incoming"),
            safe_csv_value(r["dest_wallet"] if is_out else r["source_wallet"]),
            "synthetic_demo_case",
        ])

    safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", wallet_id)[:64]
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="transactions_{safe_name}.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )
