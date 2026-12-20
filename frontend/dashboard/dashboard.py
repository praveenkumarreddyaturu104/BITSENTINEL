from typing import Dict, Any
from frontend.dashboard.cards import build_kpi_cards
from frontend.dashboard.charts import get_risk_distribution_chart_data, get_activity_trend_data

class DashboardView:
    def __init__(self, api_client=None):
        self.api_client = api_client

    def get_context(self, stats: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "kpi_cards": build_kpi_cards(stats),
            "risk_distribution": get_risk_distribution_chart_data(),
            "activity_trend": get_activity_trend_data()
        }

dashboard_view = DashboardView()
