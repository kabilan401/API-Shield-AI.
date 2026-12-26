"""Pydantic schemas for Phase 6: Risk Analysis, Prevention, Incidents & Reports."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

RiskLevel = Literal["low", "medium", "high", "critical"]
IncidentStatus = Literal["open", "investigating", "resolved", "false_positive"]


# --- Risk ---
class RiskFactor(BaseModel):
    factor: str
    points: int
    detail: str


class IPRiskAssessment(BaseModel):
    source_ip: str
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    factors: List[RiskFactor]
    explanation: str
    recent_event_count: int
    failed_auth_attempts: int
    latest_anomaly_score: Optional[float] = None
    is_blocked: bool


class RiskDistribution(BaseModel):
    low: int
    medium: int
    high: int
    critical: int


class RiskSummaryResponse(BaseModel):
    window_minutes: int
    avg_request_risk_score: float
    max_request_risk_score: int
    request_risk_distribution: RiskDistribution
    high_risk_requests: int
    critical_risk_requests: int
    top_risky_ips: List[IPRiskAssessment]


# --- Blocked IPs & Prevention Settings ---
class BlockedIPCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip_address: str = Field(min_length=2, max_length=64)
    reason: str = Field(min_length=3, max_length=500)
    duration_minutes: Optional[int] = Field(default=15, ge=1, le=43200)


class BlockedIPOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip_address: str
    reason: str
    blocked_by: str
    is_active: bool
    blocked_at: datetime
    expires_at: Optional[datetime] = None
    unblocked_at: Optional[datetime] = None
    unblocked_by_id: Optional[int] = None


class BlockedIPListResponse(BaseModel):
    items: List[BlockedIPOut]
    total: int
    active_count: int


class PreventionSettingsOut(BaseModel):
    rate_limit_enabled: bool
    rate_limit_per_minute: int
    auto_block_enabled: bool
    auto_block_risk_threshold: int
    auto_block_duration_minutes: int
    incident_risk_threshold: int
    protected_ips: List[str]


class PreventionSettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rate_limit_enabled: Optional[bool] = None
    rate_limit_per_minute: Optional[int] = Field(default=None, ge=5, le=10000)
    auto_block_enabled: Optional[bool] = None
    auto_block_risk_threshold: Optional[int] = Field(default=None, ge=50, le=100)
    auto_block_duration_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    incident_risk_threshold: Optional[int] = Field(default=None, ge=30, le=100)
    protected_ips: Optional[List[str]] = None


# --- Incidents ---
class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_uid: str
    threat_category: str
    source_ip: str
    affected_endpoint: str
    risk_score: int
    severity: RiskLevel
    detection_reason: str
    prevention_action: str
    status: IncidentStatus
    assigned_to_id: Optional[int] = None
    resolution_notes: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime] = None


class IncidentListResponse(BaseModel):
    items: List[IncidentOut]
    total: int
    limit: int
    offset: int
    status_counts: Dict[str, int]


class IncidentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Optional[IncidentStatus] = None
    assigned_to_id: Optional[int] = Field(default=None, ge=1)
    resolution_notes: Optional[str] = Field(default=None, max_length=2000)


# --- Security Reports ---
class ReportSummaryResponse(BaseModel):
    generated_at: datetime
    window_minutes: int
    traffic: Dict[str, Any]
    threats: Dict[str, Any]
    risk: Dict[str, Any]
    prevention: Dict[str, Any]
    inventory: Dict[str, Any]
    incidents: Dict[str, Any]
    ai_anomaly: Dict[str, Any]
