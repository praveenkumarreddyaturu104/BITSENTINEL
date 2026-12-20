"""SSRF-hardened live Bitcoin Mempool API proxy endpoints."""
from fastapi import APIRouter, HTTPException, Path, Query

from backend.services.mempool_service import BTC_ADDRESS_RE, TXID_RE, mempool_service

router = APIRouter(prefix="/mempool", tags=["Live Mempool API"])


@router.get("/status")
def get_mempool_status():
    providers = mempool_service.probe_all_providers()
    any_online = any(p["online"] for p in providers)
    active = next((p for p in providers if p["online"]), None)
    return {
        "online": any_online,
        "active_provider": active["name"] if active else None,
        "tip_height": active["tip_height"] if active else None,
        "providers": providers,
    }


@router.get("/overview")
def get_mempool_overview():
    return mempool_service.get_overview()


@router.get("/tx/{txid}")
def get_mempool_tx(txid: str = Path(..., min_length=64, max_length=64)):
    if not TXID_RE.match(txid):
        raise HTTPException(status_code=400, detail="Invalid txid format (64 hex chars required).")
    try:
        res = mempool_service.lookup_transaction(txid)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not res.get("found"):
        raise HTTPException(status_code=404, detail="Transaction not found on reachable Mempool providers.")
    return res


@router.get("/address/{address}")
def get_mempool_address(address: str = Path(..., min_length=14, max_length=75)):
    if not BTC_ADDRESS_RE.match(address):
        raise HTTPException(status_code=400, detail="Invalid Bitcoin address format.")
    try:
        res = mempool_service.lookup_address(address)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not res.get("found"):
        raise HTTPException(status_code=404, detail="Address not found on reachable Mempool providers.")
    return res


@router.get("/address/{address}/txs")
def get_mempool_address_txs(
    address: str = Path(..., min_length=14, max_length=75),
    pages: int = Query(2, ge=1, le=5, description="Pagination depth (page 1 up to 50 txs, then 25/page)"),
):
    if not BTC_ADDRESS_RE.match(address):
        raise HTTPException(status_code=400, detail="Invalid Bitcoin address format.")
    try:
        res = mempool_service.lookup_address_transactions(address, max_pages=pages)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not res.get("found"):
        raise HTTPException(status_code=404, detail="Address transactions unavailable on reachable providers.")
    return res
