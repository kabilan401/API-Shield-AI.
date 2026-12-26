"""Phase 2 authentication, JWT issuance, RBAC user management, and auth audit routes."""

from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_user, require_roles
from app.core.security import (
    create_access_token,
    dummy_verify_password,
    hash_password,
    verify_password,
)
from app.db.session import get_db
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.schemas.auth import (
    SecurityEventOut,
    TokenResponse,
    UserLoginRequest,
    UserOut,
    UserRegisterRequest,
    UserRoleUpdateRequest,
    UserStatusUpdateRequest,
)
from app.services.audit import record_security_event

router = APIRouter(prefix="/auth", tags=["Authentication & RBAC"])

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
)
def register_user(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    """Register a new standard user account (always assigned role='user')."""
    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing is not None:
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
            http_method=request.method,
            severity="low",
            risk_score=20,
            detection_reason="Registration attempt with an already registered email address.",
            action_taken="rejected_409",
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hash_password(payload.password),
        role="user",  # Never trust client-supplied roles (BOPLA/privilege escalation prevention).
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse)
def login_user(
    payload: UserLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Authenticate a user and issue a signed JWT access token."""
    source_ip = get_client_ip(request)
    now = datetime.now(timezone.utc)
    user = db.scalar(select(User).where(User.email == payload.email))

    if user is None:
        dummy_verify_password()
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=source_ip,
            endpoint=request.url.path,
            http_method=request.method,
            severity="medium",
            risk_score=40,
            detection_reason="Failed login attempt for unknown email address.",
            action_taken="rejected_401",
            metadata_json={"email": payload.email},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    locked_until = _ensure_utc(user.locked_until)
    if locked_until and locked_until > now:
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=source_ip,
            endpoint=request.url.path,
            http_method=request.method,
            severity="high",
            risk_score=65,
            detection_reason="Login attempt against a temporarily locked account.",
            action_taken="rejected_423",
            user_id=user.id,
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked due to repeated failed login attempts.",
        )

    if not verify_password(payload.password, user.hashed_password):
        user.failed_login_attempts += 1
        reason = f"Invalid password (attempt {user.failed_login_attempts})."
        severity = "medium"
        risk_score = min(40 + user.failed_login_attempts * 8, 85)

        if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
            # Avoid permanent/accidental admin lockout while flagging high-risk brute force.
            if user.role != "admin":
                user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
                reason = (
                    f"Account temporarily locked for {LOCKOUT_MINUTES} minutes after "
                    f"{user.failed_login_attempts} failed login attempts."
                )
            else:
                reason = (
                    f"Repeated failed login attempts ({user.failed_login_attempts}) "
                    "targeting an admin account (auto-lockout skipped to prevent admin lockout)."
                )
            severity = "high"
            risk_score = 80

        db.commit()
        record_security_event(
            db,
            threat_category="Broken Authentication",
            rule_code="API2",
            source_ip=source_ip,
            endpoint=request.url.path,
            http_method=request.method,
            severity=severity,
            risk_score=risk_score,
            detection_reason=reason,
            action_taken="rejected_401",
            user_id=user.id,
            metadata_json={"failed_login_attempts": user.failed_login_attempts},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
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
            detection_reason="Login attempt for deactivated user account.",
            action_taken="rejected_403",
            user_id=user.id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated.",
        )

    # Successful login resets failure counter.
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    db.commit()
    db.refresh(user)

    token, _jti, expires_at = create_access_token(subject=str(user.id), role=user.role)
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_at=expires_at,
        user=UserOut.model_validate(user),
    )


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)) -> User:
    """Return the authenticated user's profile."""
    return current_user


@router.get("/users", response_model=List[UserOut])
def list_users(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> List[User]:
    """Admin-only: list registered users."""
    return list(db.scalars(select(User).order_by(User.id.asc()).offset(offset).limit(limit)))


@router.patch("/users/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: int,
    payload: UserRoleUpdateRequest,
    admin_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> User:
    """Admin-only: update a user's RBAC role while preventing self-lockout."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target.id == admin_user.id and payload.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot remove their own admin role.",
        )

    target.role = payload.role
    db.commit()
    db.refresh(target)
    return target


@router.patch("/users/{user_id}/status", response_model=UserOut)
def update_user_status(
    user_id: int,
    payload: UserStatusUpdateRequest,
    admin_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> User:
    """Admin-only: activate or deactivate a user account while preventing self-lockout."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target.id == admin_user.id and not payload.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account.",
        )

    target.is_active = payload.is_active
    if payload.is_active:
        target.failed_login_attempts = 0
        target.locked_until = None
    db.commit()
    db.refresh(target)
    return target


@router.get("/security-events", response_model=List[SecurityEventOut])
def list_auth_security_events(
    limit: int = Query(default=50, ge=1, le=200),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> List[SecurityEvent]:
    """Admin/Analyst-only: inspect recorded authentication, BOLA, and BFLA events."""
    stmt = select(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(limit)
    return list(db.scalars(stmt))
