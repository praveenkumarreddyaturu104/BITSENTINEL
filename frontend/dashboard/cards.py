from typing import Dict, Any, List

def build_kpi_cards(stats: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {"title": "Total Transactions", "value": f"{stats.get('total_transactions', 248523):,}", "change": "+12.4%", "is_positive": True},
        {"title": "Active Wallets", "value": f"{stats.get('active_wallets', 38421):,}", "change": "+5.2%", "is_positive": True},
        {"title": "High-Risk Wallets", "value": f"{stats.get('high_risk_wallets', 142):,}", "change": "+8", "is_alert": True},
        {"title": "Active Alerts", "value": str(stats.get('active_alerts', 37)), "change": "5 critical", "is_alert": True},
        {"title": "Anomalies Detected", "value": str(stats.get('anomalies_detected', 196)), "change": "22% unreviewed", "is_alert": True},
        {"title": "Avg Risk Score", "value": f"{stats.get('avg_risk_score', 42.6):.1f}", "change": "Elevated", "is_alert": False},
        {"title": "Transactions Today", "value": f"{stats.get('transactions_today', 18742):,}", "change": "+14.8%", "is_positive": True}
    ]
