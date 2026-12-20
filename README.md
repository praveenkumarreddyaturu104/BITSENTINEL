# BitSentinel — Mempool Surveillance
## AI-Powered Monitoring & Analysis of Bitcoin Transaction (Mempool Surveillance)

---

## 📌 Executive Overview
Law enforcement and regulatory compliance teams face an exponential deluge of Bitcoin transactions. Manual tracking of complex layering, peeling chains, and money-mule networks is virtually impossible.

This platform transforms noisy, high-velocity ledger data into an **evidence-oriented decision support story**:
> **Raw Bitcoin Data &rarr; Graph Topology &rarr; Behavioral Signals &rarr; ML Anomaly Score &rarr; 0-100 Risk Engine &rarr; Explainable Reason Codes &rarr; Actionable Court Dossier**

---

## 👥 5-Person Role Architecture (Team Division)

| Member | Role | Key Deliverable |
| :--- | :--- | :--- |
| **P1 - Sreenivas** | Frontend Lead | Application shell, navigation, Command Center, KPI cards & layout |
| **P2 - Rakesh** | Frontend Graph Engineer | Cytoscape.js graph visualizer, 1-hop/2-hop filters, node inspector |
| **P3 - Lohitha** | Frontend Investigation / Reports | Search, wallet profiling, transaction timeline, and evidence report dossier |
| **P4 - Jathin** | Backend + Database Engineer | SQLite schema, NetworkX graph neighborhood extraction, and FastAPI REST endpoints |
| **P5 - Praveen** | ML + XAI + Deployment | Isolation Forest anomaly detector, multi-signal risk engine, XAI reason codes & Docker |

---

## 🖥️ 12-Screen Interactive Investigation Suite

1. **Command Center (Main Dashboard):** 7 KPI metrics, live risk distribution donut chart, hourly transaction throughput, and recent alert tickers.
2. **Risk Overview:** 7-day risk trend line charts, top 5 behavioral risk drivers, and top monitored high-risk entities.
3. **Alerts Queue:** Real-time alert triage, status filtering (New, Reviewing, Investigating, Resolved), and instant inspection routing.
4. **Wallet Search & Quick Profile:** Instant lookup with auto-suggest and entity summaries.
5. **Wallet Profile:** Comprehensive forensic statistics (wallet age, degree, fan-in/fan-out, outgoing ratio, balance).
6. **Transaction Activity:** Chronological ledger records, direction analysis (incoming/outgoing), fees, and timestamps.
7. **Network Graph:** Interactive Cytoscape.js network visualizer with 1-hop and 2-hop neighborhood expansion, risk node coloring, and real-time attribute inspection.
8. **Suspicious Path Tracing:** Multi-hop fund dispersion tracking (*"Follow the Money"* chain: `W-1042 -> W-873 -> W-667 -> W-521`).
9. **AI / Anomaly Engine:** Unsupervised Isolation Forest scoring (`0.91 Highly Anomalous`) and top feature contribution space.
10. **Risk Engine:** Composite 0-100 risk score breakdown:
    $$\text{Risk} = 0.30 \times S_{\text{ML}} + 0.25 \times S_{\text{Graph}} + 0.25 \times S_{\text{Tx}} + 0.20 \times S_{\text{Temporal}}$$
11. **Why Flagged? (XAI):** Human-interpretable forensic reason cards with concrete evidence transaction counters.
12. **Evidence & Report:** Exportable court dossier with printable PDF styling, JSON download, and CSV export.

---

## 🚀 Quickstart & Execution

### 1. Launch Platform
```bash
python run.py
```
*Or double click `run.bat` on Windows.*

The script will automatically:
1. Initialize the SQLite database (`data/bitcoin.db`) and seed all forensic cases.
2. Train and export the Isolation Forest model (`models/model.pkl`).
3. Start the FastAPI server on `http://127.0.0.1:8000`.
4. Open the interactive dashboard in your default browser.

### 2. Run Automated Verification Tests
```bash
python -m unittest tests/test_backend.py
python -m unittest tests/test_ml.py
python -m unittest tests/test_frontend.py
```

### 3. API Documentation
Navigate to `http://127.0.0.1:8000/docs` for interactive Swagger UI documentation covering all REST endpoints.

---

## 📂 Project Structure
```
AVL-Forensic-Project/
├── backend/
│   ├── api/             # Wallets, Transactions, Investigation REST APIs
│   ├── services/        # Database (SQLite), Graph (NetworkX), Risk & XAI
│   ├── config.py
│   ├── schemas.py       # Pydantic data contracts
│   └── main.py          # FastAPI application root
├── frontend/
│   ├── dashboard/       # KPI cards, charts, command center views
│   ├── investigation/   # Search, wallet profile, timeline, filters
│   ├── graph/           # Cytoscape styles and layout definitions
│   ├── components/      # UI helpers, sidebar, navbar
│   ├── static/          # CSS stylesheets and client JavaScript
│   └── templates/       # Interactive 12-screen HTML template
├── ml/
│   ├── features.py      # Feature engineering
│   ├── isolation_forest.py # Unsupervised anomaly detector
│   ├── risk_engine.py   # 0-100 composite risk scoring
│   ├── xai.py           # Feature importance attribution
│   ├── reason_codes.py  # Forensic explanation cards
│   └── train.py         # Pipeline trainer
├── presentation/
│   ├── DEMO_SCRIPT.md   # 3-5 Minute Demo Script
│   └── CASE_W1042_SUMMARY.md # Target Wallet W-1042 Case Brief
├── tests/               # Backend, ML, and Frontend test suites
├── data/                # SQLite DB and synthetic Elliptic-format dataset
├── models/              # Serialized ML models and scalers
├── docker/              # Dockerfile and Docker Compose
├── run.py               # One-click startup script
├── run.bat              # Windows batch launcher
└── requirements.txt     # Python dependencies
```
