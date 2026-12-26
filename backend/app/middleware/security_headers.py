"""Pure ASGI middleware applying defensive HTTP security response headers (API8)."""

from starlette.types import ASGIApp, Message, Receive, Scope, Send

_BASE_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"strict-origin-when-cross-origin"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    (b"x-xss-protection", b"0"),
]


class SecurityHeadersMiddleware:
    """Adds baseline security headers and disables caching on /auth/* responses."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", "/"))

        async def send_with_headers(message: Message) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", ()))
                existing = {k.lower() for k, _ in headers}
                for key, value in _BASE_HEADERS:
                    if key not in existing:
                        headers.append((key, value))
                if path.startswith("/auth"):
                    if b"cache-control" not in existing:
                        headers.append((b"cache-control", b"no-store"))
                    if b"pragma" not in existing:
                        headers.append((b"pragma", b"no-cache"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)
