CYTOSCAPE_STYLES = [
    {
        "selector": "node",
        "style": {
            "label": "data(label)",
            "color": "#f8fafc",
            "font-size": "11px",
            "font-family": "Inter, system-ui, sans-serif",
            "text-valign": "bottom",
            "text-margin-y": 6,
            "background-color": "#38bdf8",
            "width": 36,
            "height": 36,
            "border-width": 2,
            "border-color": "#0ea5e9",
            "transition-property": "background-color, line-color, target-arrow-color",
            "transition-duration": "0.3s"
        }
    },
    {
        "selector": "node[node_type = 'target']",
        "style": {
            "background-color": "#ef4444",
            "border-color": "#fca5a5",
            "border-width": 4,
            "width": 54,
            "height": 54,
            "font-weight": "bold",
            "font-size": "13px"
        }
    },
    {
        "selector": "node[risk_level = 'HIGH']",
        "style": {
            "background-color": "#f97316",
            "border-color": "#fdba74",
            "border-width": 3,
            "width": 44,
            "height": 44
        }
    },
    {
        "selector": "node[risk_level = 'CRITICAL']",
        "style": {
            "background-color": "#dc2626",
            "border-color": "#fecaca",
            "border-width": 4,
            "width": 50,
            "height": 50
        }
    },
    {
        "selector": "edge",
        "style": {
            "width": 2,
            "line-color": "#475569",
            "target-arrow-color": "#475569",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            "arrow-scale": 1.1,
            "opacity": 0.8
        }
    },
    {
        "selector": "edge[?is_suspicious]",
        "style": {
            "width": 3.5,
            "line-color": "#f43f5e",
            "target-arrow-color": "#f43f5e",
            "line-style": "dashed",
            "opacity": 1.0
        }
    },
    {
        "selector": "node:selected",
        "style": {
            "border-width": 4,
            "border-color": "#38bdf8",
            "shadow-blur": 15,
            "shadow-color": "#38bdf8",
            "shadow-opacity": 0.9
        }
    }
]
