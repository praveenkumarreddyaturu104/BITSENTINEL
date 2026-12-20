from typing import List, Dict, Any

class TimelineComponent:
    def format_transactions_timeline(self, tx_list: List[Dict[str, Any]]) -> Dict[str, Any]:
        incoming = [t for t in tx_list if t.get("direction") == "Incoming"]
        outgoing = [t for t in tx_list if t.get("direction") == "Outgoing"]
        return {
            "total_items": len(tx_list),
            "incoming_count": len(incoming),
            "outgoing_count": len(outgoing),
            "transactions": tx_list
        }

timeline_component = TimelineComponent()
