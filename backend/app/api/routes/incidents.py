"""Phase 6 Incident Management REST endpoints."""

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models.user import User
from app.schemas.prevention import (
    IncidentListResponse,
    IncidentOut,
    IncidentUpdateRequest,
)
from app.services.incidents import (
    get_incident_by_identifier,
    query_incidents,
    update_incident,
)

router = APIRouter(prefix="/api/incidents", tags=["Incident Management"])


@router.get("", response_model=IncidentListResponse)
def list_incidents(
    status_filter: Optional[Literal["open", "investigating", "resolved", "false_positive"]] = Query(
        default=None, alias="status"
    ),
    severity: Optional[Literal["low", "medium", "high", "critical"]] = Query(default=None),
    threat_category: Optional[str] = Query(default=None, max_length=120),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """List security incidents with filtering and status summary counts."""
    return query_incidents(
        db,
        status=status_filter,
        severity=severity,
        threat_category=threat_category,
        source_ip=source_ip,
        limit=limit,
        offset=offset,
    )


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(
    incident_id: str,
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> object:
    """Retrieve a single incident by numeric ID or incident_uid (INC-...)."""
    incident = get_incident_by_identifier(db, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    return incident


@router.patch("/{incident_id}", response_model=IncidentOut)
def modify_incident(
    incident_id: str,
    payload: IncidentUpdateRequest,
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> object:
    """Investigate, assign, or resolve a security incident."""
    incident = get_incident_by_identifier(db, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )
    if payload.assigned_to_id is not None:
        assignee = db.get(User, payload.assigned_to_id)
        if assignee is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Assigned user not found.",
            )
    return update_incident(
        db,
        incident=incident,
        status=payload.status,
        assigned_to_id=payload.assigned_to_id,
        resolution_notes=payload.resolution_notes,
    )
