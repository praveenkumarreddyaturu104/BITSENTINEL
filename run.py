import os
import sys
import subprocess
import webbrowser
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

def main():
    print("==================================================================")
    print("  BITSENTINEL — MEMPOOL SURVEILLANCE")
    print("  AI-POWERED MONITORING & ANALYSIS OF BITCOIN TRANSACTION")
    print("  FORENSIC DECISION SUPPORT PLATFORM")
    print("==================================================================")

    # 1. Initialize Database & Seed
    print("\n[Step 1/3] Initializing SQLite database and seeding forensic cases...")
    from backend.services.database import init_database, seed_database
    init_database()
    seed_database()

    # 2. Train and export ML models
    print("\n[Step 2/3] Verifying / Training Isolation Forest anomaly detection model...")
    from ml.train import train_and_export_models
    train_and_export_models()

    # 3. Launch FastAPI Server
    print("\n[Step 3/3] Starting FastAPI Server on http://127.0.0.1:8000...")
    print(">> Open your browser at: http://127.0.0.1:8000")
    print(">> API documentation at: http://127.0.0.1:8000/docs")
    print(">> Golden Demo Target: W-1042")
    print("\nPress Ctrl+C to stop the server.")

    # Try opening browser after a brief delay
    def open_browser():
        time.sleep(1.5)
        webbrowser.open("http://127.0.0.1:8000")

    import threading
    threading.Thread(target=open_browser, daemon=True).start()

    import uvicorn
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)

if __name__ == "__main__":
    main()
