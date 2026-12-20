# Case Dossier Summary: Target Wallet W-1042
**Investigation Status:** Active / High Priority Triage  
**Case Subject:** Bitcoin Address Entity `W-1042`  
**Composite Risk Rating:** 87 / 100 (HIGH RISK / CRITICAL ANOMALY)  
**Assigned Analyst:** BitSentinel Forensics Unit  

---

### 1. Executive Summary
Wallet `W-1042` surfaced on April 26, 2026, triggering multiple high-severity automated alerts within the surveillance perimeter. Behavioral characterization demonstrates classic automated money-mule dispersion: sudden acceleration in transaction velocity, high fan-out dispersion across 142 distinct counterparties, and rapid multi-hop layering.

---

### 2. Forensic Profile & Metrics
- **Wallet Age:** 2.4 years
- **Total Historical Receipts:** 12.48 BTC
- **Total Transferred / Dispersed:** 18.32 BTC
- **Incoming Transactions:** 142
- **Outgoing Transactions:** 391 (Ratio: 2.75x)
- **Direct Counterparty Entities:** 142
- **Network Degree:** 298
- **Fan-In / Fan-Out:** In: 76 / Out: 142
- **Isolation Forest Anomaly Score:** 0.91 / 1.00

---

### 3. Suspicious Fund Dispersion Path ("Follow the Money")
The system uncovered the following primary laundering chain across intermediate layering hops:

```
[ W-1042 (Origin) ]
       │
       │ (3.20 BTC • Hop Risk: 72)
       ▼
[ W-873 (Layering Hop 1) ]
       │
       │ (5.80 BTC • Hop Risk: 68)
       ▼
[ W-667 (Layering Hop 2) ]
       │
       │ (3.45 BTC • Hop Risk: 79)
       ▼
[ W-521 (Dispersion Sink) ]
```

- **Total Path Volume:** 12.45 BTC
- **Execution Window:** 48 Hours
- **Chain Velocity:** High

---

### 4. Primary Evidentiary Reason Codes
1. **High Fan-Out Behavior:** Disproportionate ratio of outgoing counterparties to incoming counterparties. 142 unique addresses received funds within the observation window.
2. **Unusual Transaction Burst:** 67 transactions executed with inter-transaction latency under 3 minutes, strongly indicative of automated script/bot execution.
3. **Graph Topology Deviation:** Network neighborhood clustering coefficient deviates by 3.8 standard deviations from the legitimate peer cluster.

---

### 5. Recommended Actions
- Issue preservation notice to downstream exchange associated with sink entity `W-521`.
- Flag all 1-hop and 2-hop connected wallets in watchlist for automated transaction monitoring.
- Export full JSON/CSV evidentiary packet to case filing repository.
