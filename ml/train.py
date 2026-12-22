import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from backend.config import DATA_DIR, MODELS_DIR, DATASET_PATH, MODEL_PATH, SCALER_PATH
from backend.services.database import get_db_connection, init_database, seed_database
from ml.features import extract_wallet_features, FEATURE_NAMES

def train_and_export_models():
    print("Initializing DB and generating training data...")
    init_database()
    seed_database()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM wallets")
    rows = cursor.fetchall()
    conn.close()

    feature_matrix = []
    wallet_ids = []
    labels = []

    for r in rows:
        row_dict = dict(r)
        wallet_ids.append(row_dict["wallet_id"])
        vec = extract_wallet_features(row_dict)
        feature_matrix.append(vec)
        # Label: 1 if risk > 60 else 0
        labels.append(1 if row_dict["risk_score"] >= 60.0 else 0)

    X = np.array(feature_matrix)
    y = np.array(labels)

    # Save dataset CSV
    df = pd.DataFrame(X, columns=FEATURE_NAMES)
    df["wallet_id"] = wallet_ids
    df["is_suspicious"] = y
    df.to_csv(DATASET_PATH, index=False)
    print(f"Exported {len(df)} records to {DATASET_PATH}")

    # Fit Robust Scaler and Isolation Forest
    scaler = RobustScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=150,
        contamination=0.15,
        random_state=42
    )
    model.fit(X_scaled)

    # Save artifacts
    with open(MODEL_PATH, "wb") as f:
        pickle.dump(model, f)
    with open(SCALER_PATH, "wb") as f:
        pickle.dump(scaler, f)

    # Record honest baseline provenance metadata (SEC-D05)
    import json
    meta = {
        "model": "IsolationForest (baseline synthetic wallet demo)",
        "dataset_rows": int(len(df)),
        "note": "Synthetic 60-wallet demo baseline with no holdout split; real evaluation lives in models/ensemble/iforest_v2_metrics.json.",
    }
    with open(MODELS_DIR / "baseline_metrics.json", "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(meta, indent=2) + "\n")

    # Refresh manifest entries for baseline artifacts when retrained deliberately (LF endings)
    from ml.integrity import MANIFEST_PATH, compute_sha256
    if MANIFEST_PATH.exists():
        lines = []
        updated = {
            "model.pkl": compute_sha256(MODEL_PATH),
            "scaler.pkl": compute_sha256(SCALER_PATH),
        }
        for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[1].replace("\\", "/") in updated:
                rel = parts[1].replace("\\", "/")
                lines.append(f"{updated[rel]}  {rel}")
            else:
                lines.append(line)
        with open(MANIFEST_PATH, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")

    print(f"Successfully trained and saved models to {MODELS_DIR}")

if __name__ == "__main__":
    train_and_export_models()
