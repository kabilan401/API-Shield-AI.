"""Phase 1 core endpoints: root service info and health check."""

from datetime import datetime, timezone

from fastapi import APIRouter, Response, status

from app.core.config import settings
from app.db.session import check_database_connection
from app.schemas.common import HealthResponse, RootResponse

router = APIRouter(tags=["Health & Status"])


@router.get("/", response_model=RootResponse)
def read_root() -> RootResponse:
    """Return APIShield AI service metadata."""
    return RootResponse(
        service=settings.APP_NAME,
        status="running",
        version=settings.APP_VERSION,
        phase="Phase 6 - Risk Analysis, Automated Prevention, Incidents & Reports",
        docs_url="/docs",
    )


@router.get("/health", response_model=HealthResponse)
def health_check(response: Response) -> HealthResponse:
    """Verify API availability and live database connectivity."""
    db_ok = check_database_connection()
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(
        status="healthy" if db_ok else "degraded",
        database="connected" if db_ok else "disconnected",
        timestamp=datetime.now(timezone.utc),
    )
