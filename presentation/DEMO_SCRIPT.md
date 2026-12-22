# BitSentinel — 3 to 5 Minute Demo Script
## "Follow the Money: AI-Powered Monitoring & Analysis of Bitcoin Transaction (Mempool Surveillance)"

---

### Key Presentation Rule
> *"The model is not the story. The investigation is the story; the AI model is one defensible source of evidence inside it."*

---

| Timestamp | Speaker Narration | Screen Action |
| :--- | :--- | :--- |
| **0:00 - 0:30** | "Honorable judges, Bitcoin traffic is too dense and fast for human analysts to investigate transaction-by-transaction. Our platform transforms this overwhelming stream of raw ledger data into a prioritized, explainable forensic investigation." | Open **Command Center (Screen 1)**. Point to the **248,523 total transactions**, the **37 active alerts**, and the **Risk Distribution** chart. |
| **0:30 - 1:00** | "Rather than reacting after millions have been laundered, our proactive monitoring engine flags anomalous behaviors early. Here in the alert queue, wallet **W-1042** has surfaced with an urgent risk score of **87/100**." | Click on **Alerts Dashboard (Screen 3)**. Highlight alert `A-1042` with status *New* and risk `87.0`. Click **Inspect**. |
| **1:00 - 1:45** | "Before rushing to conclusions, an investigator needs context. Looking at the profile of **W-1042**, we see it is 2.4 years old with 18.32 BTC moved. But look at the imbalance: 391 outgoing transfers versus 142 incoming, and an abnormal surge concentrated in a very short window." | Open **Wallet Profile (Screen 5)**. Point to the Outgoing Tx Count (391) and Fan-out metric (142). Show the **Transaction Activity Timeline (Screen 6)**. |
| **1:45 - 2:30** | "Instead of reading hundreds of ledger rows, we follow the topological relationships. Our interactive Cytoscape network visualizer expands the 1-hop and 2-hop neighborhood around W-1042, revealing an immediate fan-out dispersion pattern to multiple intermediary entities." | Open **Network Graph (Screen 7)**. Click **2-Hop**. Select a node to show real-time graph attributes in the inspector. |
| **2:30 - 3:00** | "Next, we follow the money trail. Our multi-hop graph path engine traces the laundering path: 3.20 BTC moved to W-873, then 5.80 BTC to W-667, and finally 3.45 BTC into sink W-521. This rapid dispersion across intermediary hops indicates deliberate peeling and layering." | Open **Suspicious Path (Screen 8)**. Point to the animated chain: `W-1042 -> W-873 -> W-667 -> W-521`. |
| **3:00 - 3:45** | "How do the scores work? The `W-1042` case uses a curated sample anomaly score of 0.91 for walkthrough clarity, distinct from our live Elliptic **AAI** lab where `GraphSAGE` + `LSTM` feed Logistic Fusion and `iforest_v2` runs standalone (not part of the fused score)." | Open **AI / Anomaly (Screen 9)** & **Risk Engine (Screen 10)**. Point out the Sample Demo badge and standalone `iforest_v2` disclosure. |
| **3:45 - 4:15** | "Crucially for judicial and law enforcement standards, black-box scores are unacceptable. Our Explainable AI module generates concrete reason cards directly linked to evidentiary transaction clusters: 142 connected counterparties, 67 burst transfers, and abnormal neighborhood clustering." | Open **Why Flagged? (Screen 11)**. Click **View Evidence** on the high fan-out card. |
| **4:15 - 5:00** | "Finally, the platform compiles all verified signals into a court-ready evidence dossier. With one click, the investigator can export the complete audit trail as JSON or print an official forensic report ready for immediate legal action. This is true AI decision support." | Open **Evidence & Report (Screen 12)**. Show the printable dossier, click **Download JSON**, and conclude. |

---

### Golden Answers for Judge Questions

1. **Q: Are the dashboard numbers live Bitcoin transactions?**
   - *A:* Only the **`LIVE MAINNET`** strip and **Live Mempool API** view query real Bitcoin nodes (`mempool.emzy.de`, `blockstream.info`, `mempool.space`). The **`DEMO BASELINE`** KPIs / `W-1042` case are curated synthetic fixtures (`source_mode: curated_demo_fixture`), and **AAI** runs on the **`HISTORICAL REPLAY`** Elliptic graph (`82,965` TXs, `T-30..T-49`).

2. **Q: Did you use a supervised or unsupervised model?**
   - *A:* **AAI** uses supervised `GraphSAGE` (live/cached NumPy, parity `695/695` TP) + audited `LSTM` inside Logistic Fusion. **Isolation Forest v2 (`iforest_v2`) is standalone and is NOT part of the fused score** (`169` features, Test ROC `0.8430` vs deprecated legacy `0.1971`). The `W-1042` `0.91` score is a curated sample fixture, not computed by Isolation Forest.

3. **Q: Does your model falsely accuse innocent users?**
   - *A:* No. Flags are **uncalibrated triage leads for human review**, never proof of guilt. Empirical calibration (`Brier 0.0512`, `ECE 0.0457`, illicit base rate `6.50%`), post-`T-42` drift, and analyst feedback (`false_positive` / `legitimate` / `needs_investigation`) are tracked transparently with a SHA-256 hash-chained audit trail.
