"""Phase 3 API endpoint inventory REST endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models.api_endpoint import ApiEndpoint
from app.models.user import User
from app.schemas.inventory import (
    ApiEndpointOut,
    EndpointDetailResponse,
    EndpointUpdateRequest,
    InventoryListResponse,
    InventorySyncResponse,
)
from app.services.inventory import (
    get_endpoint_detail,
    query_inventory,
    sync_documented_endpoints,
)

router = APIRouter(prefix="/api/inventory", tags=["API Inventory Management"])


@router.get("", response_model=InventoryListResponse)
def list_inventory(
    is_documented: Optional[bool] = Query(default=None),
    method: Optional[str] = Query(default=None, max_length=16),
    unexpected_only: bool = Query(default=False),
    search: Optional[str] = Query(default=None, max_length=256),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """List discovered documented and undocumented API endpoints with summary metrics."""
    return query_inventory(
        db,
        is_documented=is_documented,
        method=method,
        unexpected_only=unexpected_only,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.post("/sync", response_model=InventorySyncResponse)
def sync_inventory(
    request: Request,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict:
    """Admin-only: rediscover and synchronize FastAPI routes into api_endpoints."""
    return sync_documented_endpoints(request.app, db)


@router.get("/{endpoint_id}", response_model=EndpointDetailResponse)
def get_inventory_endpoint(
    endpoint_id: int,
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Return detailed telemetry and recent requests for a single API endpoint."""
    detail = get_endpoint_detail(db, endpoint_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API endpoint not found in inventory.",
        )
    return detail


@router.patch("/{endpoint_id}", response_model=ApiEndpointOut)
def update_inventory_endpoint(
    endpoint_id: int,
    payload: EndpointUpdateRequest,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> ApiEndpoint:
    """Admin-only: update documentation, active status, or expected role metadata."""
    endpoint = db.get(ApiEndpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="API endpoint not found in inventory.",
        )
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(endpoint, field, value)
    db.commit()
    db.refresh(endpoint)
    return endpoint
