"""Phase 6 unified Security Analytics & Reporting endpoint."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.base import utc_now
from app.db.session import get_db
from app.models.incident import Incident
from app.models.user import User
from app.schemas.prevention import ReportSummaryResponse
from app.services.detection import get_threats_summary
from app.services.inventory import query_inventory
from app.services.ml_detector import get_model_status
from app.services.prevention import count_active_blocked_ips, list_blocked_ips
from app.services.risk import get_risk_summary
from app.services.traffic import get_traffic_summary

router = APIRouter(prefix="/api/reports", tags=["Security Analytics & Reports"])


@router.get("/summary", response_model=ReportSummaryResponse)
def reports_summary(
    window_minutes: int = Query(default=60, ge=1, le=10080),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Return a consolidated executive and SOC security report from live database data."""
    traffic = get_traffic_summary(db, window_minutes=window_minutes)
    threats = get_threats_summary(db, window_minutes=window_minutes)
    risk = get_risk_summary(db, window_minutes=window_minutes)
    inv = query_inventory(db, limit=1, offset=0)["summary"]
    blocked = list_blocked_ips(db)
    model_info = get_model_status(db)

    total_incidents = db.scalar(select(func.count(Incident.id))) or 0
    incident_counts = {
        st: db.scalar(select(func.count(Incident.id)).where(Incident.status == st)) or 0
        for st in ("open", "investigating", "resolved", "false_positive")
    }

    return {
        "generated_at": utc_now(),
        "window_minutes": window_minutes,
        "traffic": {
            "total_requests": traffic["total_requests"],
            "window_requests": traffic["window_requests"],
            "requests_per_minute": traffic["requests_per_minute"],
            "unique_source_ips": traffic["unique_source_ips"],
            "error_rate_percent": traffic["error_rate_percent"],
            "avg_response_time_ms": traffic["avg_response_time_ms"],
            "blocked_requests": traffic["blocked_requests"],
            "status_breakdown": traffic["status_breakdown"],
            "top_endpoints": traffic["top_endpoints"][:5],
        },
        "threats": {
            "total_events": threats["total_events"],
            "window_events": threats["window_events"],
            "severity_breakdown": threats["severity_breakdown"],
            "by_rule": threats["by_rule"],
        },
        "risk": {
            "avg_request_risk_score": risk["avg_request_risk_score"],
            "max_request_risk_score": risk["max_request_risk_score"],
            "distribution": risk["request_risk_distribution"],
            "top_risky_ips": risk["top_risky_ips"][:5],
        },
        "prevention": {
            "active_blocked_ips": count_active_blocked_ips(db),
            "total_block_records": blocked["total"],
            "blocked_requests": traffic["blocked_requests"],
        },
        "inventory": inv,
        "incidents": {
            "total_incidents": total_incidents,
            "by_status": incident_counts,
        },
        "ai_anomaly": {
            "is_trained": model_info["is_trained"],
            "backend_engine": model_info["backend_engine"],
            "prediction_summary": model_info["prediction_summary"],
            "evaluation_metrics": model_info["evaluation_metrics"],
        },
    }
