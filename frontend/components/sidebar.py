NAV_ITEMS = [
    {"id": "tab-dashboard", "label": "Command Center", "icon": "layout-dashboard", "badge": None},
    {"id": "tab-risk-overview", "label": "Risk Overview", "icon": "shield-alert", "badge": "High"},
    {"id": "tab-alerts", "label": "Alerts Queue", "icon": "bell", "badge": "37"},
    {"id": "tab-search", "label": "Wallet Search", "icon": "search", "badge": None},
    {"id": "tab-wallet-profile", "label": "Wallet Profile", "icon": "wallet", "badge": "W-1042"},
    {"id": "tab-activity", "label": "Transaction Activity", "icon": "activity", "badge": None},
    {"id": "tab-network-graph", "label": "Network Graph", "icon": "share-2", "badge": "Interactive"},
    {"id": "tab-suspicious-path", "label": "Suspicious Path", "icon": "git-branch", "badge": "Chain"},
    {"id": "tab-ai-anomaly", "label": "AI / Anomaly", "icon": "cpu", "badge": "0.91"},
    {"id": "tab-risk-engine", "label": "Risk Engine", "icon": "sliders", "badge": "87/100"},
    {"id": "tab-why-flagged", "label": "Why Flagged? (XAI)", "icon": "help-circle", "badge": "Explain"},
    {"id": "tab-evidence-report", "label": "Evidence & Report", "icon": "file-text", "badge": "Export"}
]

def get_navigation():
    return NAV_ITEMS
