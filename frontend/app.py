"""
Frontend application controller for BitSentinel (Mempool Surveillance).
Can be executed directly or run through the FastAPI web server.
"""
import sys
from pathlib import Path

# Add root directory to sys.path
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from frontend.dashboard.dashboard import dashboard_view
from frontend.investigation.wallet import wallet_component
from frontend.graph.graph_view import graph_view
from frontend.components.navbar import render_navbar
from frontend.components.sidebar import get_navigation

def main():
    print("==================================================")
    print("BitSentinel — Mempool Surveillance")
    print("AI-Powered Monitoring & Analysis of Bitcoin Transaction")
    print("==================================================")
    nav = render_navbar()
    print(f"Title: {nav['title']} - {nav['subtitle']}")
    print(f"Active Case: {nav['case_badge']}")
    print(f"Available Views: {len(get_navigation())} Views Registered")
    print("To launch the interactive UI, run: python run.py")

if __name__ == "__main__":
    main()
