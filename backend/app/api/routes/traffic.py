"""Phase 3 API traffic monitoring REST endpoints."""

from datetime import datetime
from typing import Literal, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models.user import User
from app.schemas.traffic import TrafficListResponse, TrafficSummaryResponse
from app.services.traffic import get_traffic_summary, query_traffic_logs

router = APIRouter(prefix="/api/traffic", tags=["API Traffic Monitoring"])


@router.get("", response_model=TrafficListResponse)
def list_api_traffic(
    source_ip: Optional[str] = Query(default=None, max_length=64),
    method: Optional[str] = Query(default=None, max_length=16),
    path: Optional[str] = Query(default=None, max_length=256),
    status_code: Optional[int] = Query(default=None, ge=100, le=599),
    status_class: Optional[Literal["2xx", "3xx", "4xx", "5xx"]] = Query(default=None),
    is_blocked: Optional[bool] = Query(default=None),
    since: Optional[datetime] = Query(default=None),
    until: Optional[datetime] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """List monitored HTTP request metadata with search, filters, and pagination."""
    return query_traffic_logs(
        db,
        source_ip=source_ip,
        method=method,
        path=path,
        status_code=status_code,
        status_class=status_class,
        is_blocked=is_blocked,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )


@router.get("/summary", response_model=TrafficSummaryResponse)
def traffic_summary(
    window_minutes: int = Query(default=60, ge=1, le=10080),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Return aggregated API traffic statistics for the specified time window."""
    return get_traffic_summary(db, window_minutes=window_minutes)
