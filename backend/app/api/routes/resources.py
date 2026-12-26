"""User-owned resource CRUD routes demonstrating strict BOLA prevention."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_user
from app.db.session import get_db
from app.models.resource import ProtectedResource
from app.models.user import User
from app.schemas.resource import (
    ProtectedResourceCreate,
    ProtectedResourceOut,
    ProtectedResourceUpdate,
)
from app.services.audit import record_security_event

router = APIRouter(prefix="/api/resources", tags=["Protected Resources (BOLA Demo)"])


def _get_resource_with_bola_check(
    resource_id: int,
    request: Request,
    current_user: User,
    db: Session,
) -> ProtectedResource:
    """Fetch a resource and enforce object-level ownership (admin bypasses for auditing)."""
    resource = db.get(ProtectedResource, resource_id)
    if resource is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found.",
        )

    if resource.owner_id != current_user.id and current_user.role != "admin":
        record_security_event(
            db,
            threat_category="Broken Object Level Authorization",
            rule_code="API1",
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
            http_method=request.method,
            severity="high",
            risk_score=75,
            detection_reason=(
                f"User ID {current_user.id} attempted unauthorized {request.method} access "
                f"to resource ID {resource.id} owned by user ID {resource.owner_id}."
            ),
            action_taken="rejected_403",
            user_id=current_user.id,
            metadata_json={
                "resource_id": resource.id,
                "resource_owner_id": resource.owner_id,
                "actor_id": current_user.id,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this resource.",
        )

    return resource


@router.post("", response_model=ProtectedResourceOut, status_code=status.HTTP_201_CREATED)
def create_resource(
    payload: ProtectedResourceCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProtectedResource:
    """Create a protected API asset owned by the authenticated user."""
    resource = ProtectedResource(
        name=payload.name,
        description=payload.description,
        environment=payload.environment,
        sensitivity=payload.sensitivity,
        owner_id=current_user.id,
    )
    db.add(resource)
    db.commit()
    db.refresh(resource)
    return resource


@router.get("", response_model=List[ProtectedResourceOut])
def list_resources(
    request: Request,
    scope: str = Query(default="mine", pattern="^(mine|all)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ProtectedResource]:
    """List only the current user's resources (admins may pass scope=all)."""
    if scope == "all":
        if current_user.role != "admin":
            record_security_event(
                db,
                threat_category="Broken Function Level Authorization",
                rule_code="API5",
                source_ip=get_client_ip(request),
                endpoint=request.url.path,
                http_method="GET",
                severity="high",
                risk_score=70,
                detection_reason=(
                    f"Non-admin user ID {current_user.id} requested scope=all on resources."
                ),
                action_taken="rejected_403",
                user_id=current_user.id,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only administrators may list all users' resources.",
            )
        stmt = select(ProtectedResource).order_by(ProtectedResource.id.asc())
    else:
        stmt = (
            select(ProtectedResource)
            .where(ProtectedResource.owner_id == current_user.id)
            .order_by(ProtectedResource.id.asc())
        )
    return list(db.scalars(stmt))


@router.get("/{resource_id}", response_model=ProtectedResourceOut)
def get_resource(
    resource_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProtectedResource:
    """Retrieve a single resource only if owned by the caller or caller is admin."""
    return _get_resource_with_bola_check(resource_id, request, current_user, db)


@router.patch("/{resource_id}", response_model=ProtectedResourceOut)
def update_resource(
    resource_id: int,
    payload: ProtectedResourceUpdate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProtectedResource:
    """Update a resource only if owned by the caller or caller is admin."""
    resource = _get_resource_with_bola_check(resource_id, request, current_user, db)
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(resource, field, value)
    db.commit()
    db.refresh(resource)
    return resource


@router.delete("/{resource_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_resource(
    resource_id: int,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Delete a resource only if owned by the caller or caller is admin."""
    resource = _get_resource_with_bola_check(resource_id, request, current_user, db)
    db.delete(resource)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
