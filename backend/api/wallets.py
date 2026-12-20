import json
from typing import List

from fastapi import APIRouter, HTTPException, Path, Query

from backend.schemas import GraphResponse, WalletDetail, WalletSummary
from backend.services.database import get_db_connection
from backend.services.graph_service import graph_service
from backend.services.risk_service import risk_service
from ml.features import get_feature_dict

router = APIRouter(tags=["Wallets"])

WALLET_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"


@router.get("/wallets", response_model=List[WalletSummary])
def list_wallets(
    limit: int = Query(50, ge=1, le=100),
    min_risk: float = Query(0.0, ge=0.0, le=100.0),
):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT wallet_id, risk_score, risk_level, wallet_age_years, total_sent_btc,
                   total_received_btc, incoming_tx_count, outgoing_tx_count, degree, fan_in, fan_out
            FROM wallets
            WHERE risk_score >= ?
            ORDER BY risk_score DESC
            LIMIT ?
            """,
            (min_risk, limit),
        )
        rows = cursor.fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@router.get("/wallet/{wallet_id}", response_model=WalletDetail)
def get_wallet(wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM wallets WHERE wallet_id = ?", (wallet_id,))
        row = cursor.fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Wallet not found.")

    w_dict = dict(row)
    tags = json.loads(w_dict.get("tags", "[]")) if w_dict.get("tags") else []

    assessment = risk_service.get_wallet_assessment(wallet_id)
    comp = assessment["composition"] if assessment else {
        "ml_anomaly": 25.0,
        "graph_behavior": 25.0,
        "transaction_behavior": 25.0,
        "temporal_behavior": 25.0,
    }

    return {
        "wallet_id": w_dict["wallet_id"],
        "risk_score": w_dict["risk_score"],
        "risk_level": w_dict["risk_level"],
        "wallet_age_years": w_dict["wallet_age_years"],
        "total_received_btc": w_dict["total_received_btc"],
        "total_sent_btc": w_dict["total_sent_btc"],
        "incoming_tx_count": w_dict["incoming_tx_count"],
        "outgoing_tx_count": w_dict["outgoing_tx_count"],
        "avg_tx_value_btc": w_dict["avg_tx_value_btc"],
        "connected_entities": w_dict["connected_entities"],
        "degree": w_dict["degree"],
        "fan_in": w_dict["fan_in"],
        "fan_out": w_dict["fan_out"],
        "risk_breakdown": comp,
        "tags": tags,
    }


@router.get("/wallet/{wallet_id}/features")
def get_wallet_features(wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM wallets WHERE wallet_id = ?", (wallet_id,))
        row = cursor.fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Wallet not found.")

    return {
        "wallet_id": wallet_id,
        "features": get_feature_dict(dict(row)),
    }


@router.get("/wallet/{wallet_id}/risk")
def get_wallet_risk(wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN)):
    assessment = risk_service.get_wallet_assessment(wallet_id)
    if not assessment:
        raise HTTPException(status_code=404, detail="Wallet not found.")
    return assessment


@router.get("/wallet/{wallet_id}/graph", response_model=GraphResponse)
def get_wallet_graph(
    wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN),
    hops: int = Query(1, ge=1, le=2),
):
    return graph_service.get_neighborhood_subgraph(wallet_id, hops=hops)
