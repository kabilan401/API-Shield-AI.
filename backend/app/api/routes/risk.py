"""Phase 6 Risk Analysis Engine REST endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models.user import User
from app.schemas.prevention import IPRiskAssessment, RiskSummaryResponse
from app.services.risk import assess_ip_risk, get_risk_summary

router = APIRouter(prefix="/api/risk", tags=["Risk Analysis Engine"])


@router.get("/summary", response_model=RiskSummaryResponse)
def risk_summary(
    window_minutes: int = Query(default=60, ge=1, le=10080),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Return risk score distribution and top risky source IPs with explanations."""
    return get_risk_summary(db, window_minutes=window_minutes)


@router.get("/assess", response_model=IPRiskAssessment)
def assess_single_ip(
    source_ip: str = Query(min_length=1, max_length=64),
    window_minutes: int = Query(default=60, ge=1, le=10080),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Compute a detailed, factor-by-factor 0-100 risk score explanation for an IP."""
    return assess_ip_risk(db, source_ip=source_ip.strip(), window_minutes=window_minutes)
