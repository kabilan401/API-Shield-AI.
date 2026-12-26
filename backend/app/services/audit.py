"""Security audit logging service persisting events to PostgreSQL and JSON logs."""

from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.core.logging_config import get_audit_logger
from app.models.security_event import SecurityEvent
from app.services.incidents import create_or_update_incident
from app.services.prevention import block_ip_address, policy

audit_logger = get_audit_logger()


def record_security_event(
    db: Session,
    *,
    threat_category: str,
    rule_code: Optional[str],
    source_ip: str,
    endpoint: str,
    http_method: str,
    severity: str,
    risk_score: int,
    detection_reason: str,
    action_taken: str = "blocked",
    user_id: Optional[int] = None,
    metadata_json: Optional[Dict[str, Any]] = None,
) -> Optional[SecurityEvent]:
    """Write a security event to the DB (best effort) and emit a structured audit log."""
    event_payload = {
        "threat_category": threat_category,
        "rule_code": rule_code,
        "source_ip": source_ip,
        "endpoint": endpoint,
        "http_method": http_method,
        "user_id": user_id,
        "severity": severity,
        "risk_score": risk_score,
        "detection_reason": detection_reason,
        "action_taken": action_taken,
        "metadata": metadata_json or {},
    }
    audit_logger.warning("Security event detected", extra={"event_data": event_payload})

    try:
        event = SecurityEvent(
            threat_category=threat_category,
            rule_code=rule_code,
            source_ip=source_ip,
            endpoint=endpoint,
            http_method=http_method,
            user_id=user_id,
            severity=severity,
            risk_score=risk_score,
            detection_reason=detection_reason,
            action_taken=action_taken,
            metadata_json=metadata_json,
        )
        db.add(event)
        db.commit()
        db.refresh(event)

        # Automated incident generation & IP blocking for high/critical detections.
        if risk_score >= policy.incident_risk_threshold:
            prevention_action = action_taken
            if risk_score >= policy.auto_block_risk_threshold:
                blocked = block_ip_address(
                    db,
                    ip_address=source_ip,
                    reason=f"Auto-blocked ({rule_code or threat_category}): {detection_reason}",
                    blocked_by="automated",
                    duration_minutes=policy.auto_block_duration_minutes,
                    is_automated=True,
                )
                if blocked is not None:
                    prevention_action = f"auto_blocked_ip_{policy.auto_block_duration_minutes}m"

            create_or_update_incident(
                db,
                threat_category=threat_category,
                source_ip=source_ip,
                affected_endpoint=endpoint,
                risk_score=risk_score,
                detection_reason=detection_reason,
                prevention_action=prevention_action,
            )

        return event
    except Exception as exc:
        db.rollback()
        audit_logger.error(
            "Failed to persist security event to database",
            extra={"event_data": {"error_type": type(exc).__name__}},
        )
        return None
