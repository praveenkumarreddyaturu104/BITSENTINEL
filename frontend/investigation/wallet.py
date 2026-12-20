from typing import Dict, Any

class WalletProfileComponent:
    def format_profile_view(self, wallet_detail: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "wallet_id": wallet_detail.get("wallet_id"),
            "risk_score": wallet_detail.get("risk_score"),
            "risk_level": wallet_detail.get("risk_level"),
            "wallet_age": f"{wallet_detail.get('wallet_age_years', 0):.1f} years",
            "total_received": f"{wallet_detail.get('total_received_btc', 0):.2f} BTC",
            "total_sent": f"{wallet_detail.get('total_sent_btc', 0):.2f} BTC",
            "incoming_tx": wallet_detail.get("incoming_tx_count", 0),
            "outgoing_tx": wallet_detail.get("outgoing_tx_count", 0),
            "avg_tx_value": f"{wallet_detail.get('avg_tx_value_btc', 0):.3f} BTC",
            "connected_entities": wallet_detail.get("connected_entities", 0),
            "degree": wallet_detail.get("degree", 0),
            "fan_in": wallet_detail.get("fan_in", 0),
            "fan_out": wallet_detail.get("fan_out", 0),
            "tags": wallet_detail.get("tags", []),
            "risk_breakdown": wallet_detail.get("risk_breakdown", {})
        }

wallet_component = WalletProfileComponent()
