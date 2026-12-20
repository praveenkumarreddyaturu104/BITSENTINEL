from typing import List, Literal, Optional

from fastapi import APIRouter, Path, Query

from backend.schemas import TransactionItem
from backend.services.database import get_db_connection

router = APIRouter(tags=["Transactions"])

WALLET_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"


@router.get("/transactions", response_model=List[TransactionItem])
def list_transactions(limit: int = Query(50, ge=1, le=200)):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT tx_id, timestamp, amount_btc, fee_btc, inputs_count, outputs_count, source_wallet, dest_wallet
            FROM transactions
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cursor.fetchall()
    finally:
        conn.close()

    return [
        {
            "tx_id": r["tx_id"],
            "timestamp": r["timestamp"],
            "amount_btc": r["amount_btc"],
            "fee_btc": r["fee_btc"],
            "inputs": r["inputs_count"],
            "outputs": r["outputs_count"],
            "direction": "Transfer",
            "counterparty": r["dest_wallet"],
        }
        for r in rows
    ]


@router.get("/wallet/{wallet_id}/transactions", response_model=List[TransactionItem])
def get_wallet_transactions(
    wallet_id: str = Path(..., pattern=WALLET_ID_PATTERN),
    limit: int = Query(50, ge=1, le=200),
    direction: Optional[Literal["incoming", "outgoing"]] = Query(None, description="'incoming' or 'outgoing'"),
):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        if direction == "incoming":
            query = "SELECT * FROM transactions WHERE dest_wallet = ? ORDER BY timestamp DESC LIMIT ?"
            params = (wallet_id, limit)
        elif direction == "outgoing":
            query = "SELECT * FROM transactions WHERE source_wallet = ? ORDER BY timestamp DESC LIMIT ?"
            params = (wallet_id, limit)
        else:
            query = """
            SELECT * FROM transactions
            WHERE source_wallet = ? OR dest_wallet = ?
            ORDER BY timestamp DESC LIMIT ?
            """
            params = (wallet_id, wallet_id, limit)

        cursor.execute(query, params)
        rows = cursor.fetchall()
    finally:
        conn.close()

    items = []
    for r in rows:
        is_out = r["source_wallet"] == wallet_id
        items.append({
            "tx_id": r["tx_id"],
            "timestamp": r["timestamp"],
            "amount_btc": r["amount_btc"],
            "fee_btc": r["fee_btc"],
            "inputs": r["inputs_count"],
            "outputs": r["outputs_count"],
            "direction": "Outgoing" if is_out else "Incoming",
            "counterparty": r["dest_wallet"] if is_out else r["source_wallet"],
        })
    return items
