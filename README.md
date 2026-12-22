# BitSentinel — Mempool Surveillance (v2.3)
## AI-Powered Monitoring & Analysis of Bitcoin Transaction (Mempool Surveillance)

BitSentinel is a **strictly read-only** Bitcoin mempool surveillance and decision-support platform. It never signs, broadcasts, executes, or modifies Bitcoin transactions.

---

## Data Provenance
Every screen explicitly labels the source of its numbers:
- **`LIVE MAINNET`**: Real-time telemetry from allowlisted HTTPS APIs (`#1 mempool.emzy.de` -> `#2 blockstream.info` -> `#3 mempool.space`).
- **`DEMO BASELINE`**: Synthetic investigation case (`W-1042` & 59 background wallets) stored in SQLite (`data/bitcoin.db`).
- **`HISTORICAL REPLAY`**: Real Elliptic Bitcoin Transaction Graph (`82,965` TXs, `94,132` edges, anonymized steps `T-30..T-49`) evaluated in **AAI**.

---

## Views & Capabilities (14 Interactive Screens)
1. **Command Center** — Live Mempool strip, demo baseline KPIs, activity/risk charts, priority alerts.
2. **Risk Overview** — 7-day trend, drivers, top monitored wallets.
3. **Alerts Queue** — RBAC-protected status triage, analyst feedback (`pending`, `needs_investigation`, `false_positive`, `legitimate`), feedback notes, formula-safe CSV export.
4. **Wallet Search** — Smart routing for wallet IDs, Elliptic TX IDs, and live BTC txids/addresses.
5. **Wallet Profile** — Forensic stats, risk gauge, radar profile.
6. **Transaction Activity** — 24-hour timestamps, direction filter, flow breakdown.
7. **Network Graph** — Cytoscape.js 1-hop / 2-hop ego-graph (capped at `75` nodes / `300` edges).
8. **Suspicious Path** — Cycle-safe multi-hop flow tracing with visited-set protection.
9. **AI / Anomaly** — Case anomaly score + Elliptic benchmark table + live vs. precomputed architecture summary.
10. **Risk Engine** — Weighted 0–100 composite formula (`0.30*ML + 0.25*Graph + 0.25*Tx + 0.20*Temp`).
11. **Why Flagged? (XAI)** — Evidence-linked reason cards.
12. **Evidence & Report** — Aligned JSON, server-side formula-safe CSV (`/api/v1/report/{id}/csv`), and printable PDF dossier with disclaimer & provenance.
13. **Live Mempool API** — Provider failover health (`OK / Fail / Fallback`), live TX/address lookup, paginated address history, malformed-JSON guards.
14. **AAI (Advanced AI Model Lab)** — Pure-NumPy live `GraphSAGE` (parity `Val 568/568`, `Test 695/695`), audited `LSTM` inside Logistic Fusion, **standalone `iforest_v2` (NOT part of the fused score; `169` features, Test ROC `0.8430`)**, empirical calibration curve (Brier `0.0512`, ECE `0.0457`), historical model comparison, and RBAC governance panel.

---

## Security Controls (v2.3)
- **Authentication & Sessions:** `Argon2id` (`argon2-cffi`) with stdlib memory-hard `scrypt` fallback & PBKDF2 auto-upgrade; dual-mode `HttpOnly; SameSite=Strict; Secure` cookie + `Bearer` token with same-origin CSRF check; 15m idle / 60m absolute TTL; per-user session cap (`5`); 3-tier SQLite persistent login throttling; dummy KDF timing equalization; right-side `TRUSTED_PROXY_HOPS` `X-Forwarded-For` extraction.
- **RBAC:** 5 roles (`admin`, `ml_engineer`, `xml_engineer`/`xai_engineer`, `analyst`, `viewer`). Production fails closed strictly from env vars (`AAI_ADMIN_PASSWORD`, `AAI_ML_PASSWORD`, `AAI_XML_PASSWORD`, `AAI_ANALYST_PASSWORD`, `AAI_VIEWER_PASSWORD`) and never writes credential files to disk.
- **Tamper-Evident Audit Trail:** SHA-256 hash-chained SQLite `model_audit_log` with bounded retention (`MAX_AUDIT_ROWS`) and anonymous read throttling.
- **ML Artifact Integrity:** Pure JSON `fusion_params.json` (zero runtime `joblib.load` on startup), `models/manifest.sha256` verification, and `.pt` zip-entry size caps.
- **Web Hardening:** Strict `CSP` (`script-src 'self'`), SRI `sha384` on vendored JS, `HSTS`, `COOP`/`CORP`, `nosniff`, `DENY`, disabled prod `/docs`, SSRF-allowlisted proxy, parameterized SQLite (`WAL` + indexes), non-root Dockerfile + `HEALTHCHECK`.

---

## Quickstart & Testing
```bash
python run.py
```
Run all tests & checks:
```bash
python -m unittest discover -s tests -v
node --check frontend/static/js/app.js
node --check frontend/static/js/graph.js
```

Note: `frontend/app.py` and `frontend/{components,dashboard,graph,investigation}/*.py` are legacy Python helper modules kept for backward compatibility with `tests/test_frontend.py`; the active UI is served from `frontend/templates/index.html` and `frontend/static/`.

Free-tier hosting stays at **\$0/month** on Render (`render.yaml`, `plan: free`, peak ~`294 MB` RAM). Retrain `iforest_v2` locally via `ml/fix_iforest.py` and push updated artifacts rather than retraining inside a `512 MB` container.
