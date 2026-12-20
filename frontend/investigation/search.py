from typing import Dict, Any, Optional

class SearchComponent:
    def format_search_result(self, wallet: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "wallet_id": wallet.get("wallet_id", ""),
            "risk_score": wallet.get("risk_score", 0.0),
            "risk_level": wallet.get("risk_level", "LOW"),
            "wallet_age": f"{wallet.get('wallet_age_years', 1.0)} years",
            "outgoing_transfers": wallet.get("outgoing_tx_count", 0),
            "connected_entities": wallet.get("connected_entities", 0),
            "tags": wallet.get("tags", [])
        }

search_component = SearchComponent()
