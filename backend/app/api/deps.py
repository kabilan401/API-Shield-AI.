"""FastAPI dependency functions for authentication, RBAC, and client context."""

from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import ExpiredSignatureError, InvalidTokenError
from sqlalchemy.orm import Session

from app.core.security import decode_access_token
from app.db.session import get_db
from app.models.user import User
from app.services.audit import record_security_event

bearer_scheme = HTTPBearer(auto_error=False)


def get_client_ip(request: Request) -> str:
    """Extract client IP safely without trusting spoofable forwarding headers."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate request using a Bearer JWT access token."""
    source_ip = get_client_ip(request)
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=source_ip,
            endpoint=request.url.path,
            http_method=request.method,
            severity="medium",
            risk_score=45,
            detection_reason="Missing or malformed Bearer authentication token.",
            action_taken="rejected_401",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = int(payload["sub"])
    except ExpiredSignatureError:
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=source_ip,
            endpoint=request.url.path,
            http_method=request.method,
            severity="low",
            risk_score=30,
            detection_reason="Expired JWT access token presented.",
            action_taken="rejected_401",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except (InvalidTokenError, KeyError, ValueError, TypeError):
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=source_ip,
            endpoint=request.url.path,
            http_method=request.method,
            severity="high",
            risk_score=65,
            detection_reason="Invalid or tampered JWT access token presented.",
            action_taken="rejected_401",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.get(User, user_id)
    if user is None:
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=source_ip,
            endpoint=request.url.path,
            http_method=request.method,
            severity="high",
            risk_score=65,
            detection_reason="Valid token signature references a non-existent user account.",
            action_taken="rejected_401",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=source_ip,
            endpoint=request.url.path,
            http_method=request.method,
            severity="medium",
            risk_score=50,
            detection_reason="Deactivated account attempted to access a protected endpoint.",
            action_taken="rejected_403",
            user_id=user.id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated.",
        )

    # Attach authenticated identity to request state for traffic monitoring correlation.
    request.state.user_id = user.id
    request.state.user_role = user.role
    return user


def require_roles(*allowed_roles: str) -> Callable[..., User]:
    """Enforce role-based function-level authorization (BFLA prevention)."""

    def _role_checker(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if current_user.role not in allowed_roles:
            record_security_event(
                db,
                threat_category="Broken Function Level Authorization",
                rule_code="API5",
                source_ip=get_client_ip(request),
                endpoint=request.url.path,
                http_method=request.method,
                severity="high",
                risk_score=70,
                detection_reason=(
                    f"User role '{current_user.role}' attempted to access endpoint "
                    f"requiring role(s): {', '.join(allowed_roles)}."
                ),
                action_taken="rejected_403",
                user_id=current_user.id,
                metadata_json={
                    "actual_role": current_user.role,
                    "required_roles": list(allowed_roles),
                },
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation.",
            )
        return current_user

    # Expose role metadata for automatic API inventory discovery.
    _role_checker._allowed_roles = tuple(allowed_roles)  # type: ignore[attr-defined]
    _role_checker._requires_auth = True  # type: ignore[attr-defined]
    return _role_checker
