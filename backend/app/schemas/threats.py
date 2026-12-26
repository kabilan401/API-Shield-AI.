"""Pydantic schemas for rule-based threat detection, rules, and security checks."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class ThreatEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    threat_category: str
    rule_code: Optional[str] = None
    source_ip: str
    endpoint: str
    http_method: str
    user_id: Optional[int] = None
    api_request_id: Optional[int] = None
    severity: str
    risk_score: int
    detection_reason: str
    action_taken: str
    metadata_json: Optional[Dict[str, Any]] = None


class ThreatListResponse(BaseModel):
    items: List[ThreatEventOut]
    total: int
    limit: int
    offset: int


class RuleCountItem(BaseModel):
    rule_code: str
    category: str
    count: int
    max_risk_score: int


class OffendingIPItem(BaseModel):
    source_ip: str
    event_count: int
    max_risk_score: int


class TargetedEndpointItem(BaseModel):
    endpoint: str
    event_count: int
    max_risk_score: int


class ThreatTimelineBucket(BaseModel):
    minute: str
    events: int


class ThreatSummaryResponse(BaseModel):
    window_minutes: int
    total_events: int
    window_events: int
    severity_breakdown: Dict[str, int]
    by_rule: List[RuleCountItem]
    top_source_ips: List[OffendingIPItem]
    top_endpoints: List[TargetedEndpointItem]
    threat_timeline: List[ThreatTimelineBucket]


class DetectionRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    code: str
    name: str
    category: str
    severity: str
    description: str
    is_enabled: bool
    threshold_config: Optional[Dict[str, Any]] = None
    created_at: datetime
    updated_at: datetime


class DetectionRuleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_enabled: Optional[bool] = None
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    threshold_config: Optional[Dict[str, Any]] = None


class SSRFValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)


class SSRFValidationResponse(BaseModel):
    url: str
    is_safe: bool
    reason: str
    risk_score: int
    rule_code: Optional[str] = None


class UpstreamValidationRequest(BaseModel):
    """Simulated upstream third-party API response for safe API10 validation."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=2, max_length=80)
    payload: Dict[str, Any]


class UpstreamValidationResponse(BaseModel):
    provider: str
    is_safe: bool
    violations: List[str]
    risk_score: int
    rule_code: Optional[str] = None


class ConfigAuditFinding(BaseModel):
    check: str
    status: Literal["pass", "warning", "fail"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    detail: str


class ConfigAuditResponse(BaseModel):
    overall_status: Literal["healthy", "warning", "at_risk"]
    passed: int
    warnings: int
    failures: int
    findings: List[ConfigAuditFinding]


class SensitiveFlowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    flow_name: Literal["password_reset", "bulk_export", "payment_checkout", "otp_request"]
    reference_id: Optional[str] = Field(default=None, max_length=64)


class SensitiveFlowResponse(BaseModel):
    flow_name: str
    status: str
    recent_attempts_in_window: int
    threshold: int
    abuse_detected: bool
