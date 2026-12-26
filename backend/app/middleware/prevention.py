"""Pure ASGI automated prevention middleware (IP blocks & configurable rate limits)."""

import json
import time

from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Receive, Scope, Send

from app.db.session import SessionLocal
from app.services.prevention import (
    check_request_prevention,
    policy,
    record_blocked_request_and_incident,
)

_EXEMPT_PREFIXES = ("/docs", "/redoc", "/openapi.json", "/favicon.ico")


class PreventionMiddleware:
    """Rejects requests from blocked IPs (403) and enforces rate limits (429)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))

        if method == "OPTIONS" or path == "/health" or path.startswith(_EXEMPT_PREFIXES):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        source_ip = str(client[0]) if client and len(client) > 0 else "unknown"
        app_obj = scope.get("app")
        app_state = getattr(app_obj, "state", None)
        session_factory = getattr(app_state, "session_factory", SessionLocal)

        # 1) Active IP block check.
        block_hit = await run_in_threadpool(
            check_request_prevention, session_factory, source_ip=source_ip
        )
        if block_hit is not None:
            status_code, detail, category, risk_score, action = block_hit
            await run_in_threadpool(
                record_blocked_request_and_incident,
                session_factory,
                source_ip=source_ip,
                method=method,
                path=path,
                status_code=status_code,
                reason=detail,
                threat_category=category,
                risk_score=risk_score,
                prevention_action=action,
            )
            await self._send_json(send, status_code, {"detail": detail})
            return

        # 2) Sliding-window rate limit check (safe guard avoids blocking protected IPs on login/unblock).
        is_limited, current_count = policy.check_rate_limit(source_ip, time.monotonic())
        if is_limited:
            detail = (
                f"Rate limit exceeded ({current_count} requests in 60s; "
                f"limit is {policy.rate_limit_per_minute}/min). Please slow down."
            )
            await run_in_threadpool(
                record_blocked_request_and_incident,
                session_factory,
                source_ip=source_ip,
                method=method,
                path=path,
                status_code=429,
                reason=detail,
                threat_category="Unrestricted Resource Consumption",
                risk_score=78,
                prevention_action="rate_limited_429",
            )
            await self._send_json(
                send,
                429,
                {"detail": detail},
                extra_headers=[(b"retry-after", b"60")],
            )
            return

        await self.app(scope, receive, send)

    @staticmethod
    async def _send_json(
        send: Send,
        status_code: int,
        payload: dict,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body})
