"""
Live Bitcoin Mempool API Service with:
- Multi-provider failover (mempool.emzy.de -> blockstream.info -> mempool.space)
- Per-provider circuit breaker (avoids waiting on timed-out endpoints like mempool.space)
- Short TTL response caching to protect rate limits
- Strict SSRF hardening: allowlisted HTTPS base URLs only, strict regex validation
  for txid/address, no redirects, response byte cap
- Real-time forensic heuristic scoring for live mempool transactions
"""
from __future__ import annotations

import json
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


def _fmt_24h(epoch_sec: Optional[int]) -> Optional[str]:
    if not epoch_sec:
        return None
    try:
        return datetime.fromtimestamp(int(epoch_sec), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return None


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        if val is None or isinstance(val, bool):
            return default
        return int(float(val))
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        if val is None or isinstance(val, bool):
            return default
        return float(val)
    except (TypeError, ValueError):
        return default

import requests

from backend.config import (
    MEMPOOL_CACHE_TTL_SECONDS,
    MEMPOOL_CIRCUIT_COOLDOWN_SECONDS,
    MEMPOOL_DETAIL_CACHE_TTL_SECONDS,
    MEMPOOL_MAX_RESPONSE_BYTES,
    MEMPOOL_PROVIDERS,
)

TXID_RE = re.compile(r"^[a-fA-F0-9]{64}$")
BTC_ADDRESS_RE = re.compile(r"^(bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")


class MempoolService:
    def __init__(self):
        self._lock = threading.Lock()
        self._cache: Dict[str, Tuple[float, Any]] = {}
        self._provider_state: Dict[str, Dict[str, Any]] = {
            p["name"]: {
                "name": p["name"],
                "base_url": p["base_url"],
                "kind": p["kind"],
                "priority": p.get("priority", 99),
                "status": "unknown",
                "latency_ms": None,
                "last_checked": None,
                "last_checked_24h": None,
                "last_error": None,
                "cooldown_until": 0.0,
                "requests_ok": 0,
                "requests_fail": 0,
                "fallback_uses": 0,
            }
            for p in MEMPOOL_PROVIDERS
        }
        self._tls = threading.local()

    def _get_session(self) -> requests.Session:
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.headers.update({
                "User-Agent": "BitSentinel-Mempool-Surveillance/2.3",
                "Accept": "application/json, text/plain",
            })
            self._tls.session = sess
        return sess

    def _get_cached(self, key: str, ttl: float) -> Optional[Any]:
        with self._lock:
            entry = self._cache.get(key)
            if entry and (time.monotonic() - entry[0]) < ttl:
                return entry[1]
        return None

    def _set_cached(self, key: str, value: Any) -> None:
        with self._lock:
            # Cap cache size to prevent unbounded memory growth
            if len(self._cache) > 256:
                oldest = min(self._cache, key=lambda k: self._cache[k][0])
                self._cache.pop(oldest, None)
            self._cache[key] = (time.monotonic(), value)

    def _safe_http_get(self, base_url: str, path: str, timeout: float) -> Tuple[int, str, float]:
        # Double-check SSRF allowlist invariant
        if not any(base_url == p["base_url"] for p in MEMPOOL_PROVIDERS):
            raise ValueError("Blocked non-allowlisted provider URL")
        if not path.startswith("/") or ".." in path or "@" in path or "://" in path:
            raise ValueError("Invalid upstream API path")

        url = f"{base_url}{path}"
        t0 = time.perf_counter()
        with self._get_session().get(
            url,
            timeout=(3.0, timeout),
            allow_redirects=False,
            stream=True,
        ) as resp:
            chunks: List[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=16384):
                total += len(chunk)
                if total > MEMPOOL_MAX_RESPONSE_BYTES:
                    raise ValueError("Upstream response exceeded max allowed bytes")
                chunks.append(chunk)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            body = b"".join(chunks).decode("utf-8", errors="replace")
            return resp.status_code, body, elapsed_ms

    def _record_provider(self, name: str, ok: bool, latency_ms: Optional[float], error: Optional[str] = None, is_fallback: bool = False) -> None:
        with self._lock:
            st = self._provider_state[name]
            now_ts = int(time.time())
            st["last_checked"] = now_ts
            st["last_checked_24h"] = _fmt_24h(now_ts)
            st["latency_ms"] = latency_ms
            if ok:
                st["status"] = "online"
                st["last_error"] = None
                st["cooldown_until"] = 0.0
                st["requests_ok"] = int(st.get("requests_ok", 0)) + 1
                if is_fallback:
                    st["fallback_uses"] = int(st.get("fallback_uses", 0)) + 1
            else:
                st["status"] = "degraded"
                st["last_error"] = error
                st["cooldown_until"] = time.monotonic() + MEMPOOL_CIRCUIT_COOLDOWN_SECONDS
                st["requests_fail"] = int(st.get("requests_fail", 0)) + 1

    def _should_trip_circuit(self, status_code: Optional[int], exc: Optional[Exception] = None) -> bool:
        """Open provider circuit only on timeouts, connection errors, HTTP 429, or HTTP 5xx (FIX 2)."""
        if exc is not None:
            return isinstance(exc, (requests.exceptions.Timeout, requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError))
        if status_code is None:
            return False
        return status_code == 429 or status_code >= 500

    def _fetch_json_with_failover(
        self,
        path_for_provider,
        expect_text: bool = False,
        cache_key: Optional[str] = None,
        ttl: float = MEMPOOL_CACHE_TTL_SECONDS,
    ) -> Tuple[Optional[Any], Optional[str], Optional[float], List[str]]:
        if cache_key:
            cached = self._get_cached(cache_key, ttl)
            if cached is not None:
                return cached["data"], cached["provider"], cached["latency_ms"], []

        errors: List[str] = []
        now = time.monotonic()
        for p in MEMPOOL_PROVIDERS:
            st = self._provider_state[p["name"]]
            if st["cooldown_until"] > now:
                errors.append(f"{p['name']}: circuit-open")
                continue
            path = path_for_provider(p)
            if not path:
                continue
            try:
                status, body, latency_ms = self._safe_http_get(p["base_url"], path, p["timeout"])
                if status != 200:
                    err = f"HTTP {status}"
                    if self._should_trip_circuit(status):
                        self._record_provider(p["name"], False, latency_ms, err)
                    errors.append(f"{p['name']}: {err}")
                    continue
                data = body.strip() if expect_text else json.loads(body)
                self._record_provider(p["name"], True, latency_ms, is_fallback=bool(errors))
                if cache_key:
                    self._set_cached(cache_key, {"data": data, "provider": p["name"], "latency_ms": latency_ms})
                return data, p["name"], latency_ms, errors
            except Exception as exc:
                err_name = type(exc).__name__
                if self._should_trip_circuit(None, exc):
                    self._record_provider(p["name"], False, None, err_name)
                errors.append(f"{p['name']}: {err_name}")

        return None, None, None, errors

    def probe_all_providers(self) -> List[Dict[str, Any]]:
        """Actively probe all allowlisted Mempool API providers (used by /mempool/status)."""
        cached = self._get_cached("probe_all", 30.0)
        if cached is not None:
            return cached

        results: List[Dict[str, Any]] = []
        for p in MEMPOOL_PROVIDERS:
            try:
                status, body, latency_ms = self._safe_http_get(p["base_url"], "/blocks/tip/height", p["timeout"])
                ok = status == 200 and body.strip().isdigit()
                tip = int(body.strip()) if ok else None
                err = None if ok else f"HTTP {status}"
                if ok:
                    self._record_provider(p["name"], True, latency_ms)
                elif self._should_trip_circuit(status):
                    self._record_provider(p["name"], False, latency_ms, err)
                results.append({
                    "name": p["name"],
                    "base_url": p["base_url"],
                    "kind": p["kind"],
                    "online": ok,
                    "status": "online" if ok else "degraded",
                    "http_status": status,
                    "latency_ms": latency_ms,
                    "tip_height": tip,
                    "error": err,
                })
            except Exception as exc:
                err = f"{type(exc).__name__}: {str(exc)[:100]}"
                self._record_provider(p["name"], False, None, type(exc).__name__)
                results.append({
                    "name": p["name"],
                    "base_url": p["base_url"],
                    "kind": p["kind"],
                    "online": False,
                    "status": "offline",
                    "http_status": None,
                    "latency_ms": None,
                    "tip_height": None,
                    "error": err,
                })

        self._set_cached("probe_all", results)
        return results

    def _normalize_fees(self, raw_fees: Any, provider_kind: str) -> Dict[str, Any]:
        if isinstance(raw_fees, dict) and "fastestFee" in raw_fees:
            return {
                "fastestFee": raw_fees.get("fastestFee"),
                "halfHourFee": raw_fees.get("halfHourFee"),
                "hourFee": raw_fees.get("hourFee"),
                "economyFee": raw_fees.get("economyFee"),
                "minimumFee": raw_fees.get("minimumFee"),
            }
        # Blockstream Esplora /fee-estimates format {"1": x, "3": y, "6": z, "144": w}
        if isinstance(raw_fees, dict):
            def _pick(k, default=1):
                v = raw_fees.get(k, default)
                try:
                    return round(float(v), 2)
                except Exception:
                    return default
            return {
                "fastestFee": _pick("1", 1),
                "halfHourFee": _pick("3", 1),
                "hourFee": _pick("6", 1),
                "economyFee": _pick("144", 1),
                "minimumFee": _pick("504", 1),
            }
        return {}

    def _score_live_recent_tx(self, tx: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(tx, dict):
            tx = {}
        txid = str(tx.get("txid", "") or "")
        vsize = max(_safe_int(tx.get("vsize"), 1), 1)
        fee_sat = max(_safe_int(tx.get("fee"), 0), 0)
        value_sat = max(_safe_int(tx.get("value"), 0), 0)
        value_btc = value_sat / 1e8
        fee_rate = fee_sat / vsize

        signals: List[str] = []
        score = 12.0
        if value_btc >= 50:
            score += 42.0
            signals.append("Very high value transfer (>=50 BTC)")
        elif value_btc >= 10:
            score += 28.0
            signals.append("High value transfer (>=10 BTC)")
        elif value_btc >= 1:
            score += 12.0
            signals.append("Elevated value transfer (>=1 BTC)")

        if vsize >= 2000:
            score += 25.0
            signals.append("Large multi-I/O batch/fan-out tx")
        elif vsize >= 600:
            score += 14.0
            signals.append("Complex input/output structure")

        if fee_rate >= 30:
            score += 18.0
            signals.append("Urgent high fee-rate priority")
        elif fee_rate >= 10:
            score += 8.0
            signals.append("Above-baseline fee rate")

        score = min(98.0, round(score, 1))
        level = "HIGH" if score >= 60 else ("MEDIUM" if score >= 35 else "LOW")
        if not signals:
            signals.append("Baseline unconfirmed transfer")

        now_ts = int(time.time())
        return {
            "txid": txid,
            "value_btc": round(value_btc, 6),
            "fee_sat": fee_sat,
            "vsize": vsize,
            "fee_rate_sat_vb": round(fee_rate, 2),
            "heuristic_score": score,
            "risk_level": level,
            "signals": signals,
            "observed_at": now_ts,
            "timestamp_24h": _fmt_24h(now_ts),
        }

    def get_overview(self) -> Dict[str, Any]:
        """Returns unified live Bitcoin mempool snapshot with automatic multi-provider failover."""
        tip_raw, tip_prov, tip_lat, tip_errs = self._fetch_json_with_failover(
            lambda p: "/blocks/tip/height",
            expect_text=True,
            cache_key="tip_height",
            ttl=MEMPOOL_CACHE_TTL_SECONDS,
        )
        mempool_raw, mp_prov, mp_lat, mp_errs = self._fetch_json_with_failover(
            lambda p: "/mempool",
            cache_key="mempool_stats",
            ttl=MEMPOOL_CACHE_TTL_SECONDS,
        )
        fees_raw, fee_prov, _, fee_errs = self._fetch_json_with_failover(
            lambda p: "/v1/fees/recommended" if p["kind"] == "mempool" else "/fee-estimates",
            cache_key="mempool_fees",
            ttl=MEMPOOL_CACHE_TTL_SECONDS,
        )
        recent_raw, rec_prov, _, rec_errs = self._fetch_json_with_failover(
            lambda p: "/mempool/recent",
            cache_key="mempool_recent",
            ttl=MEMPOOL_CACHE_TTL_SECONDS,
        )
        blocks_raw, blk_prov, _, blk_errs = self._fetch_json_with_failover(
            lambda p: "/blocks",
            cache_key="recent_blocks",
            ttl=30.0,
        )

        online = tip_raw is not None and mempool_raw is not None
        fees_kind = next((p["kind"] for p in MEMPOOL_PROVIDERS if p["name"] == fee_prov), "mempool")
        fees = self._normalize_fees(fees_raw, fees_kind) if fees_raw else {}

        recent_txs = []
        if isinstance(recent_raw, list):
            recent_txs = [self._score_live_recent_tx(tx) for tx in recent_raw[:10]]

        blocks = []
        if isinstance(blocks_raw, list):
            for b in blocks_raw[:6]:
                if not isinstance(b, dict):
                    continue
                blocks.append({
                    "id": str(b.get("id", "") or ""),
                    "height": _safe_int(b.get("height"), 0),
                    "timestamp": _safe_int(b.get("timestamp"), 0),
                    "tx_count": _safe_int(b.get("tx_count"), 0),
                    "size_mb": round(_safe_float(b.get("size"), 0.0) / 1e6, 2),
                })

        fetched_ts = int(time.time())
        mp_dict = mempool_raw if isinstance(mempool_raw, dict) else None
        return {
            "online": online,
            "data_provenance": "live_bitcoin_mainnet",
            "active_provider": mp_prov or tip_prov or rec_prov or "offline",
            "latency_ms": mp_lat or tip_lat,
            "tip_height": _safe_int(tip_raw, 0) if (tip_raw and str(tip_raw).strip().isdigit()) else None,
            "mempool": {
                "count": _safe_int(mp_dict.get("count"), 0) if mp_dict else None,
                "vsize_mb": round(_safe_float(mp_dict.get("vsize"), 0.0) / 1e6, 2) if mp_dict else None,
                "total_fee_btc": round(_safe_float(mp_dict.get("total_fee"), 0.0) / 1e8, 4) if mp_dict else None,
            },
            "fees": fees,
            "recent_txs": recent_txs,
            "recent_blocks": blocks,
            "providers": [dict(v) for v in self._provider_state.values()],
            "warnings": (tip_errs + mp_errs + fee_errs + rec_errs + blk_errs)[:8],
            "fetched_at": fetched_ts,
            "fetched_at_24h": _fmt_24h(fetched_ts),
        }

    def lookup_transaction(self, txid: str) -> Dict[str, Any]:
        if not TXID_RE.match(txid):
            raise ValueError("Invalid Bitcoin txid format (expected 64 hex characters).")

        raw, prov, lat, errs = self._fetch_json_with_failover(
            lambda p: f"/tx/{txid}",
            cache_key=f"tx:{txid.lower()}",
            ttl=MEMPOOL_DETAIL_CACHE_TTL_SECONDS,
        )
        if not isinstance(raw, dict):
            return {"found": False, "txid": txid, "provider": None, "errors": errs}

        vin = raw.get("vin") if isinstance(raw.get("vin"), list) else []
        vout = raw.get("vout") if isinstance(raw.get("vout"), list) else []
        total_out_sat = sum(_safe_int(o.get("value"), 0) for o in vout if isinstance(o, dict))
        fee_sat = max(_safe_int(raw.get("fee"), 0), 0)
        size = max(_safe_int(raw.get("weight"), 0) // 4 or _safe_int(raw.get("size"), 1), 1)
        out_addrs = []
        for o in vout[:25]:
            if not isinstance(o, dict):
                continue
            addr = o.get("scriptpubkey_address")
            if addr:
                out_addrs.append({"address": str(addr), "value_btc": round(_safe_int(o.get("value"), 0) / 1e8, 6)})

        in_addrs = []
        for i in vin[:25]:
            if not isinstance(i, dict):
                continue
            prev = i.get("prevout") if isinstance(i.get("prevout"), dict) else {}
            addr = prev.get("scriptpubkey_address")
            if addr:
                in_addrs.append({"address": str(addr), "value_btc": round(_safe_int(prev.get("value"), 0) / 1e8, 6)})

        signals = []
        score = 10.0
        if len(vout) >= 10:
            score += 32.0
            signals.append(f"High fan-out ({len(vout)} outputs)")
        elif len(vout) >= 4:
            score += 14.0
            signals.append(f"Multi-output dispersion ({len(vout)} outputs)")
        if len(vin) >= 8:
            score += 20.0
            signals.append(f"Consolidation / high fan-in ({len(vin)} inputs)")
        if (total_out_sat / 1e8) >= 10:
            score += 24.0
            signals.append(f"Large transfer volume ({total_out_sat / 1e8:.3f} BTC)")
        if not (raw.get("status") or {}).get("confirmed", False):
            signals.append("Unconfirmed in live mempool")

        score = min(98.0, round(score, 1))
        status_obj = raw.get("status") if isinstance(raw.get("status"), dict) else {}
        block_time = status_obj.get("block_time")
        now_ts = int(time.time())
        return {
            "found": True,
            "data_provenance": "live_bitcoin_mainnet",
            "fetched_at_24h": _fmt_24h(now_ts),
            "provider": prov,
            "latency_ms": lat,
            "txid": raw.get("txid", txid),
            "confirmed": bool(status_obj.get("confirmed", False)),
            "block_height": status_obj.get("block_height"),
            "block_time": block_time,
            "observed_at": now_ts,
            "timestamp_24h": _fmt_24h(block_time or now_ts),
            "input_count": len(vin),
            "output_count": len(vout),
            "total_output_btc": round(total_out_sat / 1e8, 6),
            "fee_sat": fee_sat,
            "vsize": size,
            "fee_rate_sat_vb": round(fee_sat / size, 2),
            "inputs": in_addrs,
            "outputs": out_addrs,
            "heuristic_score": score,
            "risk_level": "HIGH" if score >= 60 else ("MEDIUM" if score >= 35 else "LOW"),
            "signals": signals or ["Baseline confirmed/mempool transfer"],
        }

    def lookup_address(self, address: str) -> Dict[str, Any]:
        if not BTC_ADDRESS_RE.match(address):
            raise ValueError("Invalid Bitcoin address format.")

        raw, prov, lat, errs = self._fetch_json_with_failover(
            lambda p: f"/address/{address}",
            cache_key=f"addr:{address}",
            ttl=MEMPOOL_DETAIL_CACHE_TTL_SECONDS,
        )
        if not isinstance(raw, dict):
            return {"found": False, "address": address, "provider": None, "errors": errs}

        chain = raw.get("chain_stats") if isinstance(raw.get("chain_stats"), dict) else {}
        mp = raw.get("mempool_stats") if isinstance(raw.get("mempool_stats"), dict) else {}
        funded = _safe_int(chain.get("funded_txo_sum"), 0)
        spent = _safe_int(chain.get("spent_txo_sum"), 0)
        balance_sat = funded - spent + _safe_int(mp.get("funded_txo_sum"), 0) - _safe_int(mp.get("spent_txo_sum"), 0)
        tx_count = _safe_int(chain.get("tx_count"), 0) + _safe_int(mp.get("tx_count"), 0)

        return {
            "found": True,
            "data_provenance": "live_bitcoin_mainnet",
            "fetched_at_24h": _fmt_24h(int(time.time())),
            "provider": prov,
            "latency_ms": lat,
            "address": address,
            "tx_count": tx_count,
            "confirmed_tx_count": _safe_int(chain.get("tx_count"), 0),
            "mempool_tx_count": _safe_int(mp.get("tx_count"), 0),
            "total_received_btc": round(funded / 1e8, 6),
            "total_sent_btc": round(spent / 1e8, 6),
            "balance_btc": round(balance_sat / 1e8, 6),
        }

    def lookup_address_transactions(self, address: str, max_pages: int = 2) -> Dict[str, Any]:
        """Paginated live Bitcoin address transaction fetcher (SSRF-safe, capped to protect public APIs)."""
        if not BTC_ADDRESS_RE.match(address):
            raise ValueError("Invalid Bitcoin address format.")
        pages = max(1, min(5, int(max_pages)))
        cache_key = f"addr_txs:{address}:{pages}"
        cached = self._get_cached(cache_key, MEMPOOL_DETAIL_CACHE_TTL_SECONDS)
        if cached is not None:
            return cached

        all_txs: List[Dict[str, Any]] = []
        seen = set()
        cursor: Optional[str] = None
        active_provider: Optional[str] = None
        pages_fetched = 0
        has_more = False
        errors: List[str] = []

        for page_idx in range(pages):
            if cursor is None:
                path_fn = lambda p: f"/address/{address}/txs"
            else:
                if not TXID_RE.match(cursor):
                    break
                cur_txid = cursor
                path_fn = lambda p, c=cur_txid: f"/address/{address}/txs/chain/{c}"

            raw, prov, _lat, errs = self._fetch_json_with_failover(path_fn)
            errors.extend(errs)
            if not isinstance(raw, list) or not raw:
                break
            active_provider = prov or active_provider
            pages_fetched += 1

            for tx in raw:
                if not isinstance(tx, dict):
                    continue
                txid = str(tx.get("txid", "") or "")
                if not txid or txid in seen:
                    continue
                seen.add(txid)
                vin = tx.get("vin") if isinstance(tx.get("vin"), list) else []
                vout = tx.get("vout") if isinstance(tx.get("vout"), list) else []
                received_sat = sum(
                    _safe_int(o.get("value"), 0)
                    for o in vout
                    if isinstance(o, dict) and o.get("scriptpubkey_address") == address
                )
                sent_sat = sum(
                    _safe_int((i.get("prevout") or {}).get("value"), 0)
                    for i in vin
                    if isinstance(i, dict) and isinstance(i.get("prevout"), dict) and i["prevout"].get("scriptpubkey_address") == address
                )
                net_btc = (received_sat - sent_sat) / 1e8
                status_obj = tx.get("status") if isinstance(tx.get("status"), dict) else {}
                bt = status_obj.get("block_time")
                now_ts = int(time.time())
                all_txs.append({
                    "txid": txid,
                    "confirmed": bool(status_obj.get("confirmed", False)),
                    "block_height": status_obj.get("block_height"),
                    "block_time": bt,
                    "observed_at": now_ts,
                    "timestamp_24h": _fmt_24h(bt or now_ts),
                    "input_count": len(vin),
                    "output_count": len(vout),
                    "fee_sat": max(_safe_int(tx.get("fee"), 0), 0),
                    "direction": "Incoming" if net_btc >= 0 else "Outgoing",
                    "net_btc": round(net_btc, 6),
                })

            confirmed = [tx for tx in raw if isinstance(tx, dict) and isinstance(tx.get("status"), dict) and tx["status"].get("confirmed")]
            if len(raw) < 25 or not confirmed:
                has_more = False
                break
            cursor = str(confirmed[-1].get("txid", ""))
            has_more = (page_idx + 1) >= pages
            if page_idx + 1 < pages:
                time.sleep(0.15)

        result = {
            "found": pages_fetched > 0 or bool(all_txs),
            "data_provenance": "live_bitcoin_mainnet",
            "fetched_at_24h": _fmt_24h(int(time.time())),
            "address": address,
            "provider": active_provider,
            "pages_fetched": pages_fetched,
            "txs_returned": len(all_txs),
            "has_more": has_more,
            "next_cursor": cursor if has_more else None,
            "transactions": all_txs,
            "errors": errors[:5],
        }
        if result["found"]:
            self._set_cached(cache_key, result)
        return result


mempool_service = MempoolService()
