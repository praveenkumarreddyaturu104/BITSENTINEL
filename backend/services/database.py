import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import sqlite3
import json
from datetime import datetime, timedelta
import random
from backend.config import DB_PATH, DATA_DIR

def get_db_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
    except sqlite3.OperationalError:
        pass
    return conn

def init_database():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.executescript("""
    CREATE TABLE IF NOT EXISTS wallets (
        wallet_id TEXT PRIMARY KEY,
        wallet_age_years REAL,
        total_received_btc REAL,
        total_sent_btc REAL,
        incoming_tx_count INTEGER,
        outgoing_tx_count INTEGER,
        avg_tx_value_btc REAL,
        connected_entities INTEGER,
        degree INTEGER,
        fan_in INTEGER,
        fan_out INTEGER,
        risk_score REAL,
        risk_level TEXT,
        tags TEXT
    );

    CREATE TABLE IF NOT EXISTS transactions (
        tx_id TEXT PRIMARY KEY,
        timestamp TEXT,
        amount_btc REAL,
        fee_btc REAL,
        inputs_count INTEGER,
        outputs_count INTEGER,
        source_wallet TEXT,
        dest_wallet TEXT,
        is_suspicious INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS transaction_inputs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tx_id TEXT,
        wallet_id TEXT,
        value REAL
    );

    CREATE TABLE IF NOT EXISTS transaction_outputs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tx_id TEXT,
        wallet_id TEXT,
        value REAL
    );

    CREATE TABLE IF NOT EXISTS wallet_features (
        wallet_id TEXT PRIMARY KEY,
        degree INTEGER,
        fan_in INTEGER,
        fan_out INTEGER,
        burst_freq REAL,
        avg_amount REAL,
        max_amount REAL,
        velocity REAL
    );

    CREATE TABLE IF NOT EXISTS risk_results (
        target_id TEXT PRIMARY KEY,
        risk_score REAL,
        risk_level TEXT,
        anomaly_score REAL,
        reasons_json TEXT,
        evidence_json TEXT,
        composition_json TEXT
    );

    CREATE TABLE IF NOT EXISTS alerts (
        alert_id TEXT PRIMARY KEY,
        wallet_id TEXT,
        risk_score REAL,
        risk_level TEXT,
        anomaly_score REAL,
        reason TEXT,
        timestamp TEXT,
        status TEXT,
        feedback TEXT DEFAULT 'pending',
        feedback_note TEXT DEFAULT '',
        updated_by TEXT,
        updated_at_24h TEXT
    );
    """)

    # Migration-safe column additions for existing SQLite databases
    cursor.execute("PRAGMA table_info(alerts)")
    existing_cols = {row[1] for row in cursor.fetchall()}
    migrations = [
        ("feedback", "ALTER TABLE alerts ADD COLUMN feedback TEXT DEFAULT 'pending'"),
        ("feedback_note", "ALTER TABLE alerts ADD COLUMN feedback_note TEXT DEFAULT ''"),
        ("updated_by", "ALTER TABLE alerts ADD COLUMN updated_by TEXT"),
        ("updated_at_24h", "ALTER TABLE alerts ADD COLUMN updated_at_24h TEXT"),
    ]
    for col_name, ddl in migrations:
        if col_name not in existing_cols:
            cursor.execute(ddl)

    # Performance & lookup indexes (SEC-D01)
    cursor.executescript("""
    CREATE INDEX IF NOT EXISTS idx_tx_source ON transactions(source_wallet);
    CREATE INDEX IF NOT EXISTS idx_tx_dest ON transactions(dest_wallet);
    CREATE INDEX IF NOT EXISTS idx_tx_ts ON transactions(timestamp);
    CREATE INDEX IF NOT EXISTS idx_alerts_status_risk ON alerts(status, risk_score);
    """)

    conn.commit()
    conn.close()

def seed_database():
    conn = get_db_connection()
    cursor = conn.cursor()

    # Check if already seeded
    cursor.execute("SELECT COUNT(*) FROM wallets")
    if cursor.fetchone()[0] > 0:
        conn.close()
        return

    print("Seeding database with Bitcoin forensic datasets and case W-1042...")
    # Deterministic RNG so synthetic seeds are reproducible across deploys (SEC-D02)
    rng = random.Random(42)

    # Seed core wallets
    core_wallets = [
        ("W-1042", 2.4, 12.48, 18.32, 142, 391, 0.062, 142, 298, 76, 142, 87.0, "HIGH",
         json.dumps(["High fan-out", "Burst activity", "Graph anomaly"])),
        ("W-981", 3.1, 8.12, 14.50, 95, 240, 0.051, 88, 194, 52, 95, 73.0, "HIGH",
         json.dumps(["Burst activity", "High velocity"])),
        ("W-873", 1.8, 15.60, 11.20, 64, 120, 0.098, 75, 145, 41, 64, 62.0, "MEDIUM",
         json.dumps(["Graph structure", "Intermediate hop"])),
        ("W-667", 1.5, 9.40, 8.80, 48, 76, 0.110, 52, 98, 30, 48, 58.0, "MEDIUM",
         json.dumps(["Intermediate hop", "Clustering"])),
        ("W-567", 4.0, 32.10, 29.50, 42, 65, 0.450, 60, 112, 35, 42, 54.0, "MEDIUM",
         json.dumps(["Large amount", "Dormant awake"])),
        ("W-521", 2.9, 14.20, 13.90, 38, 49, 0.280, 44, 82, 28, 38, 48.0, "MEDIUM",
         json.dumps(["Unusual timing", "Sink node"])),
        ("W-402", 5.2, 4.50, 4.10, 29, 31, 0.082, 30, 55, 22, 29, 43.0, "MEDIUM",
         json.dumps(["Fan-in/out"])),
        ("W-310", 3.8, 2.10, 1.95, 18, 19, 0.055, 20, 35, 15, 18, 38.0, "LOW",
         json.dumps(["Normal activity"])),
        ("W-204", 4.5, 1.20, 1.15, 12, 14, 0.040, 15, 25, 10, 12, 22.0, "LOW",
         json.dumps(["Clean counterparty"])),
        ("W-105", 2.1, 0.85, 0.80, 8, 9, 0.035, 10, 18, 7, 8, 18.0, "LOW",
         json.dumps(["Exchange deposit"]))
    ]

    # Generate additional 50 normal & low-risk background wallets
    for i in range(1, 51):
        wid = f"W-B{1000+i}"
        age = round(rng.uniform(0.5, 6.0), 1)
        in_cnt = rng.randint(5, 60)
        out_cnt = rng.randint(5, 60)
        rec_btc = round(rng.uniform(0.5, 20.0), 2)
        sent_btc = round(rec_btc * rng.uniform(0.7, 1.05), 2)
        avg_val = round((rec_btc + sent_btc) / (in_cnt + out_cnt), 3)
        entities = rng.randint(4, 40)
        deg = in_cnt + out_cnt
        f_in = int(deg * 0.45)
        f_out = deg - f_in
        score = round(rng.uniform(10.0, 39.0), 1)
        core_wallets.append((wid, age, rec_btc, sent_btc, in_cnt, out_cnt, avg_val, entities, deg, f_in, f_out, score, "LOW", json.dumps(["Normal"])))

    cursor.executemany("""
    INSERT INTO wallets (wallet_id, wallet_age_years, total_received_btc, total_sent_btc,
                         incoming_tx_count, outgoing_tx_count, avg_tx_value_btc,
                         connected_entities, degree, fan_in, fan_out, risk_score, risk_level, tags)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, core_wallets)

    # Seed Alerts matching Mockup Screen 3
    alerts_data = [
        ("A-1042", "W-1042", 87.0, "HIGH", 0.91, "High fan-out behavior & burst concentration", "12:41", "New"),
        ("A-1038", "W-981", 73.0, "HIGH", 0.84, "Burst activity detected in 20m window", "12:32", "Reviewing"),
        ("A-1027", "W-873", 62.0, "MEDIUM", 0.76, "Graph structure anomaly / layering hop", "11:58", "Investigating"),
        ("A-1018", "W-567", 54.0, "MEDIUM", 0.61, "Unusual transaction amount jump", "11:34", "New"),
        ("A-1008", "W-521", 48.0, "MEDIUM", 0.52, "Unusual timing / rapid dispersion", "10:12", "Resolved"),
        ("A-0998", "W-402", 43.0, "MEDIUM", 0.47, "Fan-in/out ratio divergence", "09:43", "Resolved"),
        ("A-0987", "W-310", 38.0, "LOW", 0.41, "Normal background variation", "08:21", "Resolved")
    ]
    cursor.executemany("""
    INSERT INTO alerts (alert_id, wallet_id, risk_score, risk_level, anomaly_score, reason, timestamp, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, alerts_data)

    # Seed suspicious path chain: W-1042 -> W-873 -> W-667 -> W-521
    base_time = datetime(2026, 4, 26, 12, 41)
    tx_records = []
    
    # Golden path transactions
    path_txs = [
        ("tx-p101", (base_time - timedelta(hours=48)).strftime("%Y-%m-%d %H:%M"), 3.20, 0.00012, 1, 2, "W-1042", "W-873", 1),
        ("tx-p102", (base_time - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M"), 5.80, 0.00015, 2, 2, "W-873", "W-667", 1),
        ("tx-p103", (base_time - timedelta(hours=6)).strftime("%Y-%m-%d %H:%M"), 3.45, 0.00011, 1, 1, "W-667", "W-521", 1),
    ]
    tx_records.extend(path_txs)

    # Seed transactions for W-1042 (representing recent outgoing burst and fan-out)
    for i in range(1, 150):
        t_delta = timedelta(minutes=rng.randint(5, 2880))
        tx_ts = (base_time - t_delta).strftime("%Y-%m-%d %H:%M")
        is_susp = 1 if i <= 67 else 0
        amt = round(rng.uniform(0.015, 0.28), 4) if not is_susp else round(rng.uniform(0.1, 0.95), 4)
        fee = round(rng.uniform(0.00008, 0.00025), 5)
        dest = f"W-B{1000 + (i % 50) + 1}"
        tx_records.append((f"tx-1042-{i:03d}", tx_ts, amt, fee, rng.randint(1, 3), rng.randint(1, 4), "W-1042", dest, is_susp))

    # Incoming transactions into W-1042
    for j in range(1, 40):
        t_delta = timedelta(hours=rng.randint(50, 200))
        tx_ts = (base_time - t_delta).strftime("%Y-%m-%d %H:%M")
        amt = round(rng.uniform(0.05, 0.8), 4)
        fee = round(rng.uniform(0.00005, 0.00015), 5)
        src = f"W-B{1000 + (j % 50) + 1}"
        tx_records.append((f"tx-in-1042-{j:03d}", tx_ts, amt, fee, 1, 1, src, "W-1042", 0))

    # Transactions between background wallets
    for k in range(1, 200):
        t_delta = timedelta(hours=rng.randint(1, 150))
        tx_ts = (base_time - t_delta).strftime("%Y-%m-%d %H:%M")
        src = f"W-B{1000 + rng.randint(1, 50)}"
        dest = f"W-B{1000 + rng.randint(1, 50)}"
        if src != dest:
            tx_records.append((f"tx-bg-{k:03d}", tx_ts, round(rng.uniform(0.01, 0.4), 3), 0.0001, 1, 1, src, dest, 0))

    cursor.executemany("""
    INSERT INTO transactions (tx_id, timestamp, amount_btc, fee_btc, inputs_count, outputs_count, source_wallet, dest_wallet, is_suspicious)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, tx_records)

    # Seed transaction inputs & outputs
    in_outs = []
    for tx in tx_records:
        tx_id, _, amt, _, _, _, src, dest, _ = tx
        in_outs.append((tx_id, src, amt, "in"))
        in_outs.append((tx_id, dest, amt, "out"))
    
    cursor.executemany("INSERT INTO transaction_inputs (tx_id, wallet_id, value) VALUES (?, ?, ?)",
                       [(x[0], x[1], x[2]) for x in in_outs if x[3] == "in"])
    cursor.executemany("INSERT INTO transaction_outputs (tx_id, wallet_id, value) VALUES (?, ?, ?)",
                       [(x[0], x[1], x[2]) for x in in_outs if x[3] == "out"])

    # Seed Risk results for W-1042
    w1042_reasons = [
        "High fan-out behavior: Wallet interacted with 142 recipient entities within short window.",
        "Unusual transaction burst: 67 transfers executed with minimal inter-transaction latency.",
        "Abnormal graph structure: Disproportionate out-degree fan-out indicating rapid dispersion."
    ]
    w1042_evidence = {
        "transactions_reviewed": 391,
        "connected_entities": 142,
        "suspicious_transactions": 67,
        "burst_window_hours": 4.5,
        "primary_downstream_path": ["W-1042", "W-873", "W-667", "W-521"],
        "path_amount_btc": 12.45
    }
    w1042_comp = {
        "ml_anomaly": 30.0,
        "graph_behavior": 25.0,
        "tx_behavior": 25.0,
        "temporal_behavior": 20.0
    }
    cursor.execute("""
    INSERT INTO risk_results (target_id, risk_score, risk_level, anomaly_score, reasons_json, evidence_json, composition_json)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    """, ("W-1042", 87.0, "HIGH", 0.91, json.dumps(w1042_reasons), json.dumps(w1042_evidence), json.dumps(w1042_comp)))

    conn.commit()
    conn.close()
    print("Database seeding completed successfully.")

if __name__ == "__main__":
    init_database()
    seed_database()
