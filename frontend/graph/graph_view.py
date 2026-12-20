from typing import Dict, Any
from frontend.graph.graph_styles import CYTOSCAPE_STYLES

class GraphViewComponent:
    def __init__(self):
        self.styles = CYTOSCAPE_STYLES

    def render_graph_config(self, graph_data: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "target_id": graph_data.get("target_id"),
            "hops": graph_data.get("hops", 1),
            "elements": {
                "nodes": graph_data.get("nodes", []),
                "edges": graph_data.get("edges", [])
            },
            "styles": self.styles,
            "layout": {
                "name": "concentric",
                "concentric": "function(node){ return node.data('is_target') ? 2 : 1; }",
                "levelWidth": "function(nodes){ return 1; }",
                "padding": 40
            }
        }

graph_view = GraphViewComponent()
