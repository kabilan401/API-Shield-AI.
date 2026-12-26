"""Pure ASGI middleware that monitors HTTP traffic metadata without buffering bodies."""

import time
from typing import Any, Optional

from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import settings
from app.db.session import SessionLocal
from app.services.inventory import normalize_request_path
from app.services.traffic import record_traffic_entry


def _extract_header(scope: Scope, name: bytes) -> Optional[str]:
    target = name.lower()
    for key, value in scope.get("headers", ()):
        if key.lower() == target:
            try:
                return value.decode("latin-1")
            except Exception:
                return None
    return None


def _parse_content_length(scope: Scope) -> int:
    raw = _extract_header(scope, b"content-length")
    if raw is None:
        return 0
    try:
        parsed = int(raw.strip())
        return parsed if parsed >= 0 else 0
    except ValueError:
        return 0


class TrafficMonitoringMiddleware:
    """Captures request/response metadata for API monitoring and inventory discovery.

    Never records Authorization headers, cookies, passwords, or request payloads.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or not settings.TRAFFIC_MONITORING_ENABLED:
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = normalize_request_path(str(scope.get("path", "/")))

        if method == "OPTIONS" or raw_path in settings.excluded_monitoring_paths:
            await self.app(scope, receive, send)
            return

        start = time.perf_counter()
        header_size = _parse_content_length(scope)
        received_bytes = 0
        status_code = 500
        user_agent = _extract_header(scope, b"user-agent")
        client = scope.get("client")
        source_ip = str(client[0]) if client and len(client) > 0 else "unknown"

        async def wrapped_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body") or b""
                received_bytes += len(body)
            return message

        async def wrapped_send(message: Message) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, wrapped_receive, wrapped_send)
        finally:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            request_size = max(header_size, received_bytes)

            route = scope.get("route")
            route_template: Optional[str] = None
            is_documented_route = False
            if route is not None and hasattr(route, "path") and hasattr(route, "methods"):
                route_template = str(route.path)
                route_methods = {str(m).upper() for m in (route.methods or set())}
                is_documented_route = method in route_methods

            state: Any = scope.get("state") or {}
            user_id = state.get("user_id") if isinstance(state, dict) else None

            app_obj = scope.get("app")
            app_state = getattr(app_obj, "state", None)
            session_factory = getattr(app_state, "session_factory", SessionLocal)

            await run_in_threadpool(
                record_traffic_entry,
                session_factory,
                source_ip=source_ip,
                method=method,
                raw_path=raw_path,
                route_template=route_template,
                is_documented_route=is_documented_route,
                status_code=status_code,
                response_time_ms=elapsed_ms,
                request_size_bytes=request_size,
                user_agent=user_agent,
                user_id=user_id,
            )
