"""Security incident creation, deduplication, lookup, and resolution service."""

from datetime import timedelta
from typing import Any, Dict, Optional
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging_config import get_audit_logger
from app.db.base import utc_now
from app.models.incident import Incident
from app.services.risk import classify_risk_level

audit_logger = get_audit_logger()


def create_or_update_incident(
    db: Session,
    *,
    threat_category: str,
    source_ip: str,
    affected_endpoint: str,
    risk_score: int,
    detection_reason: str,
    prevention_action: str,
    dedup_minutes: int = 10,
) -> Incident:
    """Create a new incident or escalate an existing open one for the same signature."""
    now = utc_now()
    severity = classify_risk_level(risk_score)
    cutoff = now - timedelta(minutes=dedup_minutes)

    existing = db.scalar(
        select(Incident)
        .where(
            Incident.source_ip == source_ip,
            Incident.threat_category == threat_category,
            Incident.affected_endpoint == affected_endpoint,
            Incident.status.in_(["open", "investigating"]),
            Incident.created_at >= cutoff,
        )
        .order_by(Incident.created_at.desc())
        .limit(1)
    )

    if existing is not None:
        if risk_score > existing.risk_score:
            existing.risk_score = risk_score
            existing.severity = severity
            existing.detection_reason = detection_reason
        if prevention_action and prevention_action != existing.prevention_action:
            existing.prevention_action = prevention_action
        existing.updated_at = now
        db.commit()
        db.refresh(existing)
        return existing

    incident_uid = f"INC-{now.strftime('%Y%m%d')}-{uuid4().hex[:6].upper()}"
    incident = Incident(
        incident_uid=incident_uid,
        threat_category=threat_category[:120],
        source_ip=source_ip[:64],
        affected_endpoint=affected_endpoint[:512],
        risk_score=max(0, min(100, int(risk_score))),
        severity=severity,
        detection_reason=detection_reason,
        prevention_action=prevention_action[:120],
        status="open",
        created_at=now,
        updated_at=now,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    audit_logger.warning(
        "Security incident generated",
        extra={
            "event_data": {
                "incident_uid": incident.incident_uid,
                "threat_category": incident.threat_category,
                "source_ip": incident.source_ip,
                "risk_score": incident.risk_score,
                "severity": incident.severity,
                "prevention_action": incident.prevention_action,
            }
        },
    )
    return incident


def query_incidents(
    db: Session,
    *,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    threat_category: Optional[str] = None,
    source_ip: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    filters = []
    if status:
        filters.append(Incident.status == status.lower().strip())
    if severity:
        filters.append(Incident.severity == severity.lower().strip())
    if threat_category:
        filters.append(Incident.threat_category.ilike(f"%{threat_category.strip()}%"))
    if source_ip:
        filters.append(Incident.source_ip == source_ip.strip())

    total_stmt = select(func.count(Incident.id))
    if filters:
        total_stmt = total_stmt.where(*filters)
    total = db.scalar(total_stmt) or 0

    items_stmt = (
        select(Incident)
        .order_by(Incident.created_at.desc(), Incident.id.desc())
        .offset(offset)
        .limit(limit)
    )
    if filters:
        items_stmt = items_stmt.where(*filters)
    items = list(db.scalars(items_stmt))

    status_counts = {"open": 0, "investigating": 0, "resolved": 0, "false_positive": 0}
    for st in status_counts:
        status_counts[st] = (
            db.scalar(select(func.count(Incident.id)).where(Incident.status == st)) or 0
        )

    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "status_counts": status_counts,
    }


def get_incident_by_identifier(db: Session, identifier: str) -> Optional[Incident]:
    """Lookup incident by numeric database ID or human-friendly INC-... UID."""
    if identifier.isdigit():
        found = db.get(Incident, int(identifier))
        if found is not None:
            return found
    return db.scalar(select(Incident).where(Incident.incident_uid == identifier.strip()))


def update_incident(
    db: Session,
    *,
    incident: Incident,
    status: Optional[str] = None,
    assigned_to_id: Optional[int] = None,
    resolution_notes: Optional[str] = None,
) -> Incident:
    now = utc_now()
    if status is not None:
        incident.status = status
        if status in ("resolved", "false_positive"):
            incident.resolved_at = now
        elif status in ("open", "investigating"):
            incident.resolved_at = None
    if assigned_to_id is not None:
        incident.assigned_to_id = assigned_to_id
    if resolution_notes is not None:
        incident.resolution_notes = resolution_notes
    incident.updated_at = now
    db.commit()
    db.refresh(incident)
    return incident
