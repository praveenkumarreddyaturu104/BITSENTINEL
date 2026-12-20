from typing import Dict, Any

def format_btc(value: float) -> str:
    return f"{value:,.4f} BTC"

def format_risk_badge(score: float, level: str) -> Dict[str, str]:
    if score >= 85 or level.upper() == "CRITICAL":
        return {"color": "#ef4444", "bg": "rgba(239, 68, 68, 0.15)", "label": "CRITICAL"}
    elif score >= 70 or level.upper() == "HIGH":
        return {"color": "#f97316", "bg": "rgba(249, 115, 22, 0.15)", "label": "HIGH RISK"}
    elif score >= 40 or level.upper() == "MEDIUM":
        return {"color": "#eab308", "bg": "rgba(234, 179, 8, 0.15)", "label": "MEDIUM RISK"}
    else:
        return {"color": "#22c55e", "bg": "rgba(34, 197, 94, 0.15)", "label": "LOW RISK"}

def format_alert_status(status: str) -> Dict[str, str]:
    mapping = {
        "New": {"color": "#3b82f6", "bg": "rgba(59, 130, 246, 0.15)"},
        "Reviewing": {"color": "#eab308", "bg": "rgba(234, 179, 8, 0.15)"},
        "Investigating": {"color": "#f97316", "bg": "rgba(249, 115, 22, 0.15)"},
        "Resolved": {"color": "#22c55e", "bg": "rgba(34, 197, 94, 0.15)"}
    }
    return mapping.get(status, {"color": "#94a3b8", "bg": "rgba(148, 163, 184, 0.15)"})
