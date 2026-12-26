"""Phase 6 Automated Prevention & Blocked IP management REST endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, require_roles
from app.db.session import get_db
from app.models.user import User
from app.schemas.prevention import (
    BlockedIPCreateRequest,
    BlockedIPListResponse,
    BlockedIPOut,
    PreventionSettingsOut,
    PreventionSettingsUpdateRequest,
)
from app.services.incidents import create_or_update_incident
from app.services.prevention import (
    block_ip_address,
    list_blocked_ips,
    policy,
    unblock_ip_address,
)

router = APIRouter(tags=["Automated Prevention"])


@router.get("/api/blocked-ips", response_model=BlockedIPListResponse)
def get_blocked_ips(
    active_only: bool = Query(default=False),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """List blocked source IP addresses (auto-expiring stale temporary blocks)."""
    return list_blocked_ips(db, active_only=active_only)


@router.post("/api/blocked-ips", response_model=BlockedIPOut, status_code=status.HTTP_201_CREATED)
def manual_block_ip(
    payload: BlockedIPCreateRequest,
    request: Request,
    admin_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> object:
    """Admin-only: manually block an IP address (guards against blocking caller's own IP)."""
    caller_ip = get_client_ip(request)
    target_ip = payload.ip_address.strip()
    if target_ip == caller_ip:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot manually block your own active administrator IP address.",
        )

    record = block_ip_address(
        db,
        ip_address=target_ip,
        reason=payload.reason,
        blocked_by=admin_user.email,
        duration_minutes=payload.duration_minutes,
        is_automated=False,
    )
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="IP address could not be blocked.",
        )

    create_or_update_incident(
        db,
        threat_category="Manual IP Block",
        source_ip=target_ip,
        affected_endpoint="/api/blocked-ips",
        risk_score=85,
        detection_reason=f"Administrator {admin_user.email} blocked IP: {payload.reason}",
        prevention_action=f"manual_block_{payload.duration_minutes or 'perm'}m",
    )
    return record


@router.delete("/api/blocked-ips/{ip}", response_model=BlockedIPOut)
def admin_unblock_ip(
    ip: str,
    admin_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> object:
    """Admin-only: unblock a blocked IP address."""
    record = unblock_ip_address(db, ip_address=ip, unblocked_by_user_id=admin_user.id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"IP address '{ip}' was not found in the blocklist.",
        )
    return record


@router.get("/api/prevention/settings", response_model=PreventionSettingsOut)
def get_prevention_settings(
    _admin: User = Depends(require_roles("admin")),
) -> dict:
    """Admin-only: inspect active rate-limit and auto-block thresholds."""
    return policy.as_dict()


@router.patch("/api/prevention/settings", response_model=PreventionSettingsOut)
def update_prevention_settings(
    payload: PreventionSettingsUpdateRequest,
    _admin: User = Depends(require_roles("admin")),
) -> dict:
    """Admin-only: update runtime rate-limit and auto-block settings safely."""
    return policy.update(payload.model_dump(exclude_unset=True))
