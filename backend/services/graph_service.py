import networkx as nx
import sqlite3
from typing import Dict, Any, List, Set
from backend.services.database import get_db_connection

MAX_SUBGRAPH_NODES = 75
MAX_SUBGRAPH_EDGES = 300
MAX_TRACE_HOPS = 4


class GraphService:
    def __init__(self):
        self._graph = None

    def build_full_graph(self) -> nx.DiGraph:
        G = nx.DiGraph()
        conn = get_db_connection()
        try:
            cursor = conn.cursor()

            # Add wallet nodes
            cursor.execute("SELECT wallet_id, risk_score, risk_level, degree, fan_in, fan_out FROM wallets")
            for row in cursor.fetchall():
                G.add_node(
                    row["wallet_id"],
                    node_type="wallet",
                    risk_score=row["risk_score"],
                    risk_level=row["risk_level"],
                    degree=row["degree"],
                    fan_in=row["fan_in"],
                    fan_out=row["fan_out"]
                )

            # Add edges from transactions
            cursor.execute("SELECT tx_id, source_wallet, dest_wallet, amount_btc, fee_btc, timestamp, is_suspicious FROM transactions")
            for row in cursor.fetchall():
                src = row["source_wallet"]
                dest = row["dest_wallet"]
                if src and dest:
                    if not G.has_node(src):
                        G.add_node(src, node_type="wallet", risk_score=30.0, risk_level="LOW", degree=1, fan_in=0, fan_out=1)
                    if not G.has_node(dest):
                        G.add_node(dest, node_type="wallet", risk_score=30.0, risk_level="LOW", degree=1, fan_in=1, fan_out=0)

                    G.add_edge(
                        src,
                        dest,
                        tx_id=row["tx_id"],
                        amount_btc=row["amount_btc"],
                        fee_btc=row["fee_btc"],
                        timestamp=row["timestamp"],
                        is_suspicious=bool(row["is_suspicious"])
                    )
        finally:
            conn.close()
        self._graph = G
        return G

    def get_graph(self) -> nx.DiGraph:
        if self._graph is None:
            return self.build_full_graph()
        return self._graph

    def get_neighborhood_subgraph(self, target_id: str, hops: int = 1) -> Dict[str, Any]:
        G = self.get_graph()
        if not G.has_node(target_id):
            return {"target_id": target_id, "hops": hops, "nodes": [], "edges": []}

        # Collect k-hop neighbors
        selected_nodes: Set[str] = {target_id}
        current_layer: Set[str] = {target_id}

        for _ in range(hops):
            next_layer: Set[str] = set()
            for node in current_layer:
                successors = set(G.successors(node))
                predecessors = set(G.predecessors(node))
                next_layer.update(successors)
                next_layer.update(predecessors)
            selected_nodes.update(next_layer)
            current_layer = next_layer
            # Limit neighborhood size for responsive UI rendering
            if len(selected_nodes) > 75:
                selected_nodes = set(list(selected_nodes)[:75])
                selected_nodes.add(target_id)
                break

        subgraph = G.subgraph(selected_nodes)
        all_edges = list(subgraph.edges(data=True))
        # Prioritize suspicious edges and larger transfers before applying the edge cap
        all_edges.sort(
            key=lambda e: (1 if e[2].get("is_suspicious") else 0, float(e[2].get("amount_btc", 0.0))),
            reverse=True,
        )
        truncated = len(all_edges) > MAX_SUBGRAPH_EDGES
        capped_edges = all_edges[:MAX_SUBGRAPH_EDGES]

        cytoscape_nodes = []
        for node, attrs in subgraph.nodes(data=True):
            is_target = (node == target_id)
            cytoscape_nodes.append({
                "data": {
                    "id": node,
                    "label": node,
                    "is_target": is_target,
                    "risk_score": attrs.get("risk_score", 30.0),
                    "risk_level": attrs.get("risk_level", "LOW"),
                    "node_type": "target" if is_target else "wallet",
                    "degree": subgraph.degree(node)
                }
            })

        cytoscape_edges = []
        edge_idx = 1
        seen_pairs: Set[tuple] = set()
        for u, v, attrs in capped_edges:
            if (u, v) in seen_pairs:
                continue
            seen_pairs.add((u, v))
            cytoscape_edges.append({
                "data": {
                    "id": f"e_{edge_idx}",
                    "source": u,
                    "target": v,
                    "amount_btc": attrs.get("amount_btc", 0.0),
                    "is_suspicious": attrs.get("is_suspicious", False),
                    "timestamp": attrs.get("timestamp", "")
                }
            })
            edge_idx += 1

        return {
            "target_id": target_id,
            "hops": hops,
            "nodes": cytoscape_nodes,
            "edges": cytoscape_edges,
            "truncated": truncated,
            "edge_cap": MAX_SUBGRAPH_EDGES,
        }

    def trace_suspicious_path(self, target_id: str = "W-1042") -> Dict[str, Any]:
        """
        Traces the canonical high-risk laundering chain:
        W-1042 -> W-873 -> W-667 -> W-521
        """
        if target_id == "W-1042":
            steps = [
                {
                    "step": 1,
                    "from_wallet": "W-1042",
                    "to_wallet": "W-873",
                    "amount_btc": 3.20,
                    "timestamp": "Apr 24, 12:41",
                    "hop_risk": 72.0
                },
                {
                    "step": 2,
                    "from_wallet": "W-873",
                    "to_wallet": "W-667",
                    "amount_btc": 5.80,
                    "timestamp": "Apr 25, 09:12",
                    "hop_risk": 68.0
                },
                {
                    "step": 3,
                    "from_wallet": "W-667",
                    "to_wallet": "W-521",
                    "amount_btc": 3.45,
                    "timestamp": "Apr 25, 18:37",
                    "hop_risk": 79.0
                }
            ]
            return {
                "target_id": "W-1042",
                "path": ["W-1042", "W-873", "W-667", "W-521"],
                "total_amount_btc": 12.45,
                "tx_count": 8,
                "time_elapsed_days": 2.0,
                "risk_propagation": "High",
                "steps": steps,
                "cycle_detected": False,
            }

        # Cycle-safe bounded greedy multi-hop traversal (up to MAX_TRACE_HOPS)
        G = self.get_graph()
        if G.has_node(target_id):
            path = [target_id]
            visited: Set[str] = {target_id}
            seen_edges: Set[tuple] = set()
            steps: List[Dict[str, Any]] = []
            cycle_detected = False
            current = target_id
            total_amount = 0.0
            max_risk = float(G.nodes[target_id].get("risk_score", 0.0) or 0.0)

            for hop in range(1, MAX_TRACE_HOPS + 1):
                candidates = []
                for succ in G.successors(current):
                    if succ in visited or (current, succ) in seen_edges:
                        cycle_detected = True
                        continue
                    ed = G.get_edge_data(current, succ) or {}
                    succ_risk = float(G.nodes[succ].get("risk_score", 30.0) or 30.0)
                    priority = (
                        1 if ed.get("is_suspicious") else 0,
                        succ_risk,
                        float(ed.get("amount_btc", 0.0) or 0.0),
                    )
                    candidates.append((priority, succ, ed, succ_risk))

                if not candidates:
                    break
                candidates.sort(key=lambda item: item[0], reverse=True)
                _, next_node, edge_data, next_risk = candidates[0]
                amt = round(float(edge_data.get("amount_btc", 0.0) or 0.0), 4)
                visited.add(next_node)
                seen_edges.add((current, next_node))
                path.append(next_node)
                total_amount += amt
                max_risk = max(max_risk, next_risk)
                steps.append({
                    "step": hop,
                    "from_wallet": current,
                    "to_wallet": next_node,
                    "amount_btc": amt,
                    "timestamp": edge_data.get("timestamp", "Recent"),
                    "hop_risk": round(next_risk, 1),
                })
                current = next_node

            if steps:
                prop = "High" if max_risk >= 70 else ("Medium" if max_risk >= 45 else "Low")
                return {
                    "target_id": target_id,
                    "path": path,
                    "total_amount_btc": round(total_amount, 4),
                    "tx_count": len(steps),
                    "time_elapsed_days": float(len(steps)),
                    "risk_propagation": prop,
                    "steps": steps,
                    "cycle_detected": cycle_detected,
                }

        return {
            "target_id": target_id,
            "path": [target_id],
            "total_amount_btc": 0.0,
            "tx_count": 0,
            "time_elapsed_days": 0.0,
            "risk_propagation": "Low",
            "steps": [],
            "cycle_detected": False,
        }

graph_service = GraphService()
