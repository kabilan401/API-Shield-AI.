"""Phase 4 rule-based threat detection and rules management REST endpoints."""

from datetime import datetime
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models.detection_rule import DetectionRule
from app.models.user import User
from app.schemas.threats import (
    DetectionRuleOut,
    DetectionRuleUpdateRequest,
    ThreatListResponse,
    ThreatSummaryResponse,
)
from app.services.detection import get_rule, get_threats_summary, query_threats

router = APIRouter(prefix="/api/threats", tags=["Rule-Based Threat Detection"])


@router.get("", response_model=ThreatListResponse)
def list_threats(
    rule_code: Optional[str] = Query(default=None, max_length=16),
    threat_category: Optional[str] = Query(default=None, max_length=120),
    severity: Optional[Literal["low", "medium", "high", "critical"]] = Query(default=None),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    endpoint: Optional[str] = Query(default=None, max_length=256),
    search: Optional[str] = Query(default=None, max_length=256),
    since: Optional[datetime] = Query(default=None),
    until: Optional[datetime] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """List detected threat events with filtering and pagination."""
    return query_threats(
        db,
        rule_code=rule_code,
        threat_category=threat_category,
        severity=severity,
        source_ip=source_ip,
        endpoint=endpoint,
        search=search,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )


@router.get("/summary", response_model=ThreatSummaryResponse)
def threats_summary(
    window_minutes: int = Query(default=60, ge=1, le=10080),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Return aggregated threat statistics by rule, severity, IP, endpoint, and time."""
    return get_threats_summary(db, window_minutes=window_minutes)


@router.get("/rules", response_model=List[DetectionRuleOut])
def list_detection_rules(
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> List[DetectionRule]:
    """List all 10 OWASP API Security detection rules and their thresholds."""
    return list(db.scalars(select(DetectionRule).order_by(DetectionRule.id.asc())))


@router.patch("/rules/{rule_code}", response_model=DetectionRuleOut)
def update_detection_rule(
    rule_code: str,
    payload: DetectionRuleUpdateRequest,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> DetectionRule:
    """Admin-only: enable/disable a rule or tune its severity/thresholds."""
    rule = get_rule(db, rule_code)
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule '{rule_code.upper()}' not found.",
        )
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(rule, field, value)
    db.commit()
    db.refresh(rule)
    return rule
