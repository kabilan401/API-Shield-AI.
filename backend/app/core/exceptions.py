"""Safe global exception handlers that never expose internal stack traces."""

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from app.core.logging_config import get_audit_logger
from app.db.session import SessionLocal
from app.services.audit import record_security_event

logger = get_audit_logger()


def _log_bopla_attempt(
    session_factory,
    *,
    source_ip: str,
    endpoint: str,
    http_method: str,
    forbidden_fields: list[str],
    user_id: int | None,
) -> None:
    db = session_factory()
    try:
        record_security_event(
            db,
            threat_category="Broken Object Property Level Authorization",
            rule_code="API3",
            source_ip=source_ip,
            endpoint=endpoint,
            http_method=http_method,
            severity="high",
            risk_score=72,
            detection_reason=(
                "Unauthorized/unexpected property injection attempt detected "
                f"(extra field(s): {', '.join(forbidden_fields)})."
            ),
            action_taken="rejected_422",
            user_id=user_id,
            metadata_json={"forbidden_fields": forbidden_fields},
        )
    finally:
        db.close()


def register_exception_handlers(app: FastAPI) -> None:
    """Attach safe, structured error handlers to the FastAPI app."""

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors = []
        forbidden_fields: list[str] = []
        for err in exc.errors():
            field = ".".join(str(loc) for loc in err.get("loc", []) if loc != "body")
            err_type = err.get("type", "validation_error")
            if err_type == "extra_forbidden" and field:
                forbidden_fields.append(field)
            sanitized_errors.append(
                {
                    "field": field,
                    "message": err.get("msg", "Invalid input"),
                    "type": err_type,
                }
            )

        if forbidden_fields:
            source_ip = request.client.host if request.client and request.client.host else "unknown"
            user_id = getattr(request.state, "user_id", None)
            session_factory = getattr(request.app.state, "session_factory", SessionLocal)
            await run_in_threadpool(
                _log_bopla_attempt,
                session_factory,
                source_ip=source_ip,
                endpoint=request.url.path,
                http_method=request.method,
                forbidden_fields=sorted(set(forbidden_fields)),
                user_id=user_id,
            )

        return JSONResponse(
            status_code=422,
            content={
                "detail": "Request validation failed.",
                "errors": sanitized_errors,
            },
        )

    @app.exception_handler(SQLAlchemyError)
    async def database_exception_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
        logger.error(
            "Database error occurred",
            extra={
                "event_data": {
                    "path": request.url.path,
                    "method": request.method,
                    "error_type": type(exc).__name__,
                }
            },
        )
        return JSONResponse(
            status_code=503,
            content={"detail": "Database service temporarily unavailable."},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            "Unhandled server error",
            extra={
                "event_data": {
                    "path": request.url.path,
                    "method": request.method,
                    "error_type": type(exc).__name__,
                }
            },
        )
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal server error occurred."},
        )
