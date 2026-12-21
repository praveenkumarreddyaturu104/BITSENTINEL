/* ============================================================================
   Cytoscape.js Network Graph Controller (Zero-XSS / Zero-Inline-Handler)
   Supports both the Case Investigation Graph and the Real Elliptic AI Ego-Graph
   ============================================================================ */

const cyInstances = {};
let currentGraphHops = 1;
let currentGraphLayout = "concentric";

function buildCytoscapeStyle() {
  return [
    {
      selector: "node",
      style: {
        label: "data(label)",
        color: "#e2e8f0",
        "font-size": "10px",
        "font-family": "ui-monospace, Consolas, monospace",
        "text-valign": "bottom",
        "text-margin-y": 6,
        "text-background-color": "#04070e",
        "text-background-opacity": 0.72,
        "text-background-padding": "2px",
        "text-background-shape": "roundrectangle",
        "background-color": "#0284c7",
        width: 30,
        height: 30,
        "border-width": 2,
        "border-color": "#38bdf8",
      },
    },
    {
      selector: 'node[risk_level = "MEDIUM"]',
      style: {
        "background-color": "#d97706",
        "border-color": "#fde68a",
        width: 34,
        height: 34,
      },
    },
    {
      selector: 'node[risk_level = "HIGH"]',
      style: {
        "background-color": "#ea580c",
        "border-color": "#fdba74",
        "border-width": 3,
        width: 40,
        height: 40,
      },
    },
    {
      selector: 'node[risk_level = "CRITICAL"]',
      style: {
        "background-color": "#dc2626",
        "border-color": "#fecaca",
        "border-width": 4,
        width: 46,
        height: 46,
      },
    },
    {
      selector: "node[?is_target]",
      style: {
        "background-color": "#ef4444",
        "border-color": "#fff",
        "border-width": 4,
        width: 52,
        height: 52,
        "font-weight": "bold",
        "font-size": "12px",
        color: "#ffffff",
      },
    },
    {
      selector: "edge",
      style: {
        width: 1.8,
        "line-color": "#334155",
        "target-arrow-color": "#475569",
        "target-arrow-shape": "triangle",
        "curve-style": "bezier",
        opacity: 0.78,
      },
    },
    {
      selector: "edge[?is_suspicious]",
      style: {
        width: 3,
        "line-color": "#f43f5e",
        "target-arrow-color": "#f43f5e",
        "line-style": "dashed",
        opacity: 1,
      },
    },
    {
      selector: "node:selected",
      style: {
        "border-width": 4,
        "border-color": "#38bdf8",
        "underlay-color": "#38bdf8",
        "underlay-padding": 6,
        "underlay-opacity": 0.25,
      },
    },
  ];
}

function getLayoutConfig(name) {
  if (name === "cose") {
    return {
      name: "cose",
      animate: true,
      animationDuration: 450,
      padding: 40,
      nodeRepulsion: () => 5000,
    };
  }
  if (name === "circle") {
    return { name: "circle", animate: true, animationDuration: 450, padding: 40 };
  }
  return {
    name: "concentric",
    concentric: (node) => (node.data("is_target") ? 4 : node.data("risk_level") === "HIGH" ? 3 : 2),
    levelWidth: () => 1,
    padding: 48,
    animate: true,
    animationDuration: 500,
  };
}

function safeMakeEl(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function renderNodeInspector(inspectorId, data, onPivot) {
  const inspector = document.getElementById(inspectorId);
  if (!inspector) return;
  inspector.textContent = "";

  const header = safeMakeEl("div", "flex-gap");
  const title = safeMakeEl("strong", "mono text-cyan", data.label || data.id);
  header.appendChild(title);
  if (data.is_target) {
    header.appendChild(safeMakeEl("span", "badge critical", "TARGET"));
  }
  if (data.ground_truth) {
    const gtCls = data.ground_truth === "Illicit" ? "critical" : data.ground_truth === "Licit" ? "low" : "muted";
    header.appendChild(safeMakeEl("span", `badge ${gtCls}`, `Label: ${data.ground_truth}`));
  }
  inspector.appendChild(header);

  const grid = safeMakeEl("div", "inspector-grid");
  const pairs = [
    ["Risk Score", `${data.risk_score ?? 0} / 100`],
    ["Risk Level", data.risk_level || "LOW"],
    ["Node Type", data.node_type || "wallet"],
    ["Local Degree", String(data.degree ?? 0)],
  ];
  if (data.sage_prob !== undefined) pairs.push(["GraphSAGE Prob", String(data.sage_prob)]);
  if (data.step !== undefined) pairs.push(["Time Step", `T-${data.step}`]);

  for (const [label, value] of pairs) {
    const tile = safeMakeEl("div", "stat-tile");
    tile.appendChild(safeMakeEl("span", "stat-tile-label", label));
    tile.appendChild(safeMakeEl("span", "stat-tile-val", value));
    grid.appendChild(tile);
  }
  inspector.appendChild(grid);

  if (onPivot && data.id) {
    const btnRow = safeMakeEl("div", "mt-12");
    const btn = safeMakeEl("button", "btn btn-primary btn-sm", "Set As Investigation Target");
    btn.type = "button";
    btn.addEventListener("click", () => onPivot(String(data.id)));
    btnRow.appendChild(btn);
    inspector.appendChild(btnRow);
  }
}

function initCytoscapeGraph(containerId, graphData, options = {}) {
  const container = document.getElementById(containerId);
  if (!container || typeof cytoscape === "undefined") {
    return null;
  }

  if (cyInstances[containerId]) {
    cyInstances[containerId].destroy();
    delete cyInstances[containerId];
  }

  const elements = [
    ...(graphData.nodes || []).map((n) => ({
      data: {
        id: String(n.data.id),
        label: String(n.data.label ?? n.data.id),
        is_target: Boolean(n.data.is_target),
        risk_score: Number(n.data.risk_score ?? 0),
        risk_level: String(n.data.risk_level || "LOW"),
        node_type: String(n.data.node_type || "wallet"),
        degree: Number(n.data.degree ?? 1),
        step: n.data.step,
        sage_prob: n.data.sage_prob,
        ground_truth: n.data.ground_truth,
      },
    })),
    ...(graphData.edges || []).map((e) => ({
      data: {
        id: String(e.data.id),
        source: String(e.data.source),
        target: String(e.data.target),
        amount_btc: Number(e.data.amount_btc ?? 0),
        is_suspicious: Boolean(e.data.is_suspicious),
      },
    })),
  ];

  const cy = cytoscape({
    container,
    elements,
    style: buildCytoscapeStyle(),
    layout: getLayoutConfig(options.layout || currentGraphLayout),
  });

  cyInstances[containerId] = cy;
  if (containerId === "cy-canvas-main") {
    window.cyInstance = cy;
  }

  const inspectorId = options.inspectorId || "node-inspector";
  cy.on("select", "node", (evt) => {
    renderNodeInspector(inspectorId, evt.target.data(), options.onPivot);
  });

  return cy;
}

function filterGraphHops(hops) {
  currentGraphHops = hops;
  const targetId = window.currentTargetWallet || "W-1042";
  const countEl = document.getElementById("graph-stats-pill");
  fetch(`/api/v1/wallet/${encodeURIComponent(targetId)}/graph?hops=${encodeURIComponent(hops)}`)
    .then((r) => {
      if (!r.ok) throw new Error("Failed to load graph");
      return r.json();
    })
    .then((data) => {
      if (countEl) {
        const capNote = data.truncated ? ` (capped at ${data.edge_cap || 300})` : "";
        countEl.textContent = `${data.nodes.length} nodes · ${data.edges.length} edges${capNote} · ${hops}-hop`;
      }
      initCytoscapeGraph("cy-canvas-main", data, {
        inspectorId: "node-inspector",
        layout: currentGraphLayout,
        onPivot: (id) => {
          if (typeof window.loadTargetWallet === "function") {
            window.loadTargetWallet(id);
            filterGraphHops(currentGraphHops);
          }
        },
      });
    })
    .catch((err) => {
      if (typeof window.showToast === "function") {
        window.showToast(`Graph load error: ${err.message}`, "error");
      }
    });
}

function setGraphLayout(layoutName) {
  currentGraphLayout = layoutName;
  const cy = cyInstances["cy-canvas-main"];
  if (cy) {
    cy.layout(getLayoutConfig(layoutName)).run();
  }
}

function fitGraph(containerId = "cy-canvas-main") {
  const cy = cyInstances[containerId];
  if (cy) cy.fit(undefined, 36);
}
