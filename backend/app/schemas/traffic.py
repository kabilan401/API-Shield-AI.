"""Pydantic schemas for API traffic monitoring endpoints."""

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict


class ApiRequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    source_ip: str
    method: str
    path: str
    endpoint_id: Optional[int] = None
    user_id: Optional[int] = None
    status_code: int
    response_time_ms: float
    request_size_bytes: int
    user_agent: Optional[str] = None
    risk_score: int
    risk_level: str
    is_blocked: bool
    anomaly_score: Optional[float] = None


class TrafficListResponse(BaseModel):
    items: List[ApiRequestOut]
    total: int
    limit: int
    offset: int


class StatusBreakdown(BaseModel):
    s2xx: int
    s3xx: int
    s4xx: int
    s5xx: int
    other: int


class TopEndpointStat(BaseModel):
    path: str
    method: str
    request_count: int
    error_count: int
    avg_response_time_ms: float


class TopSourceIPStat(BaseModel):
    source_ip: str
    request_count: int
    error_count: int
    blocked_count: int


class TrafficTimelineBucket(BaseModel):
    minute: str
    requests: int
    errors: int


class TrafficSummaryResponse(BaseModel):
    window_minutes: int
    total_requests: int
    window_requests: int
    requests_per_minute: float
    unique_source_ips: int
    blocked_requests: int
    error_rate_percent: float
    avg_response_time_ms: float
    max_response_time_ms: float
    total_request_bytes: int
    status_breakdown: StatusBreakdown
    method_breakdown: Dict[str, int]
    top_endpoints: List[TopEndpointStat]
    top_source_ips: List[TopSourceIPStat]
    traffic_timeline: List[TrafficTimelineBucket]
