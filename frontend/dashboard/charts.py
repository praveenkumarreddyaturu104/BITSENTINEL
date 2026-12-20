from typing import Dict, Any, List

def get_risk_distribution_chart_data():
    return {
        "labels": ["Critical", "High", "Medium", "Low"],
        "data": [8, 18, 34, 40],
        "colors": ["#ef4444", "#f97316", "#eab308", "#22c55e"]
    }

def get_activity_trend_data():
    return {
        "labels": ["00:00", "02:00", "04:00", "06:00", "08:00", "10:00", "12:00", "14:00", "16:00", "18:00", "20:00", "22:00"],
        "data": [1120, 950, 780, 890, 1450, 2200, 3100, 2850, 2600, 2100, 1750, 1340]
    }

def get_risk_trend_data():
    return {
        "labels": ["Apr 20", "Apr 21", "Apr 22", "Apr 23", "Apr 24", "Apr 25", "Apr 26"],
        "data": [38.2, 39.5, 41.0, 40.8, 43.5, 46.2, 42.6]
    }

def get_hourly_tx_data():
    return {
        "labels": [f"{h:02d}:00" for h in range(24)],
        "incoming": [12, 8, 5, 4, 6, 15, 28, 45, 62, 54, 48, 70, 85, 92, 68, 55, 42, 38, 30, 25, 20, 18, 14, 10],
        "outgoing": [8, 4, 3, 2, 5, 20, 42, 75, 110, 140, 180, 210, 260, 240, 190, 130, 85, 60, 45, 30, 22, 15, 12, 9]
    }
