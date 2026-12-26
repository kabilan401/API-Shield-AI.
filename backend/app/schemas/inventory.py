"""Pydantic schemas for API endpoint inventory management."""

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.traffic import ApiRequestOut


class ApiEndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    path: str
    method: str
    is_documented: bool
    is_active: bool
    requires_auth: bool
    expected_role: Optional[str] = None
    request_count: int
    unexpected_access_count: int
    first_seen_at: datetime
    last_seen_at: datetime


class InventorySummary(BaseModel):
    total_endpoints: int
    documented_count: int
    undocumented_count: int
    endpoints_with_unexpected_access: int


class InventoryListResponse(BaseModel):
    items: List[ApiEndpointOut]
    total: int
    limit: int
    offset: int
    summary: InventorySummary


class EndpointDetailResponse(BaseModel):
    endpoint: ApiEndpointOut
    total_logged_requests: int
    error_count: int
    unique_source_ips: int
    avg_response_time_ms: float
    max_response_time_ms: float
    status_code_breakdown: Dict[str, int]
    recent_requests: List[ApiRequestOut]


class EndpointUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_documented: Optional[bool] = None
    is_active: Optional[bool] = None
    requires_auth: Optional[bool] = None
    expected_role: Optional[str] = Field(default=None, max_length=64)


class InventorySyncResponse(BaseModel):
    discovered_total: int
    created: int
    updated: int
