from typing import List, Dict, Any, Optional, Literal
from pydantic import BaseModel, Field

class HealthResponse(BaseModel):
    status: str
    version: str
    database: str
    total_wallets: int
    total_transactions: int
    active_alerts: int

class WalletSummary(BaseModel):
    wallet_id: str
    risk_score: float
    risk_level: str
    wallet_age_years: float
    total_sent_btc: float
    total_received_btc: float
    incoming_tx_count: int
    outgoing_tx_count: int
    degree: int
    fan_in: int
    fan_out: int

class WalletDetail(BaseModel):
    wallet_id: str
    risk_score: float
    risk_level: str
    wallet_age_years: float
    total_received_btc: float
    total_sent_btc: float
    incoming_tx_count: int
    outgoing_tx_count: int
    avg_tx_value_btc: float
    connected_entities: int
    degree: int
    fan_in: int
    fan_out: int
    risk_breakdown: Dict[str, float]
    tags: List[str]

class TransactionItem(BaseModel):
    tx_id: str
    timestamp: str
    amount_btc: float
    fee_btc: float
    inputs: int
    outputs: int
    direction: str
    counterparty: Optional[str] = None

class GraphNode(BaseModel):
    data: Dict[str, Any]

class GraphEdge(BaseModel):
    data: Dict[str, Any]

class GraphResponse(BaseModel):
    target_id: str
    hops: int
    nodes: List[GraphNode]
    edges: List[GraphEdge]
    truncated: Optional[bool] = False
    edge_cap: Optional[int] = 300

class ReasonCard(BaseModel):
    title: str
    description: str
    severity: str
    evidence_count: int
    metric_key: str

class RiskAssessment(BaseModel):
    target_id: str
    risk_score: float
    risk_level: str
    anomaly_score: float
    reasons: List[str]
    evidence: Dict[str, Any]
    composition: Dict[str, float]
    reason_cards: List[ReasonCard]

class AlertItem(BaseModel):
    alert_id: str
    wallet_id: str
    risk_score: float
    risk_level: str
    anomaly_score: float
    reason: str
    timestamp: str
    status: str
    feedback: Optional[str] = "pending"
    feedback_note: Optional[str] = ""
    updated_by: Optional[str] = None
    updated_at_24h: Optional[str] = None

class AlertStatusUpdate(BaseModel):
    status: Literal["New", "Reviewing", "Investigating", "Resolved"]

class AlertFeedbackUpdate(BaseModel):
    feedback: Literal["pending", "false_positive", "legitimate", "needs_investigation"]
    note: str = Field("", max_length=240)

class SuspiciousPathStep(BaseModel):
    step: int
    from_wallet: str
    to_wallet: str
    amount_btc: float
    timestamp: str
    hop_risk: float

class SuspiciousPathResponse(BaseModel):
    target_id: str
    path: List[str]
    total_amount_btc: float
    tx_count: int
    time_elapsed_days: float
    risk_propagation: str
    steps: List[SuspiciousPathStep]
    cycle_detected: Optional[bool] = False

class EvidenceReportResponse(BaseModel):
    target_id: str
    schema_version: Optional[str] = "2.3.0"
    data_provenance: Optional[str] = "synthetic_demo_case"
    exported_at_24h: Optional[str] = None
    disclaimer: Optional[str] = None
    wallet_profile: WalletDetail
    risk_assessment: RiskAssessment
    evidence_summary: Dict[str, Any]
    categories: Dict[str, int]
    suspicious_transactions: List[TransactionItem]
    connected_paths: List[Dict[str, Any]]
