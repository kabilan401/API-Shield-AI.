"""APIShield AI FastAPI Application Entry Point (Phases 1-6)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import (
    ai,
    auth,
    health,
    incidents,
    inventory,
    prevention,
    reports,
    resources,
    risk,
    security_checks,
    threats,
    traffic,
)
from app.core.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.logging_config import configure_logging, get_audit_logger
from app.db.base import Base
from app.db.session import SessionLocal
from app import models  # noqa: F401 - register ORM metadata for table auto-creation
from app.middleware.prevention import PreventionMiddleware
from app.middleware.security_headers import SecurityHeadersMiddleware
from app.middleware.traffic_monitor import TrafficMonitoringMiddleware
from app.services.detection import seed_detection_rules
from app.services.inventory import sync_documented_endpoints

configure_logging()
audit_logger = get_audit_logger()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Ensure tables exist, sync API inventory, and seed the 10 OWASP rules on startup."""
    session_factory = getattr(app.state, "session_factory", SessionLocal)
    db = session_factory()
    try:
        # Idempotently create missing tables on fresh cloud databases (e.g. Neon/Vercel).
        Base.metadata.create_all(bind=db.get_bind())
        inv_stats = sync_documented_endpoints(app, db)
        rule_stats = seed_detection_rules(db)
        audit_logger.info(
            "Startup synchronization completed",
            extra={"event_data": {"inventory": inv_stats, "detection_rules": rule_stats}},
        )
    except Exception as exc:
        db.rollback()
        audit_logger.warning(
            "Startup synchronization skipped (database may be unavailable)",
            extra={"event_data": {"error_type": type(exc).__name__}},
        )
    finally:
        db.close()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "AI-Powered API Abuse Detection and Prevention System. "
        "Phase 6: Risk analysis, automated prevention, incident management & reports."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Middleware execution order (outermost first):
# CORS -> SecurityHeaders -> Prevention -> TrafficMonitor.
app.add_middleware(TrafficMonitoringMiddleware)
app.add_middleware(PreventionMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

register_exception_handlers(app)

app.include_router(health.router)
app.include_router(auth.router)
app.include_router(resources.router)
app.include_router(traffic.router)
app.include_router(inventory.router)
app.include_router(threats.router)
app.include_router(security_checks.router)
app.include_router(ai.router)
app.include_router(risk.router)
app.include_router(prevention.router)
app.include_router(incidents.router)
app.include_router(reports.router)
