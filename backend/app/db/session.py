"""SQLAlchemy engine and session factory for PostgreSQL (apishield_db)."""

import os
from collections.abc import Generator
from threading import Lock

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.db.base import Base

engine_kwargs: dict = {
    "pool_pre_ping": True,
    "future": True,
}

if settings.is_sqlite:
    engine_kwargs["connect_args"] = {"check_same_thread": False}
elif os.environ.get("VERCEL"):
    # Serverless containers should not hold persistent connection pools across freezes.
    engine_kwargs["poolclass"] = NullPool
else:
    engine_kwargs["pool_size"] = 10
    engine_kwargs["max_overflow"] = 20

engine = create_engine(settings.DATABASE_URL, **engine_kwargs)

SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
    class_=Session,
)

_schema_lock = Lock()
_schema_initialized = False


def ensure_schema_initialized(bind=None) -> None:
    """Idempotently ensure tables & detection rules exist even if ASGI lifespan is skipped."""
    global _schema_initialized
    if _schema_initialized:
        return
    with _schema_lock:
        if _schema_initialized:
            return
        from sqlalchemy import select
        from app import models  # noqa: F401 - register all ORM models on Base.metadata
        from app.core.security import hash_password
        from app.models.user import User
        from app.services.detection import seed_detection_rules

        target_bind = bind or engine
        Base.metadata.create_all(bind=target_bind)
        tmp_session = Session(bind=target_bind)
        try:
            seed_detection_rules(tmp_session)
            admin_pw = (settings.SEED_ADMIN_PASSWORD or "").strip()
            admin_email = (settings.SEED_ADMIN_EMAIL or "").strip().lower()
            if (
                admin_email
                and admin_pw
                and len(admin_pw) >= 8
                and "CHANGE_ME" not in admin_pw
            ):
                existing_admin = tmp_session.scalar(
                    select(User).where(User.email == admin_email)
                )
                if existing_admin is None:
                    tmp_session.add(
                        User(
                            email=admin_email,
                            full_name="APIShield Administrator",
                            hashed_password=hash_password(admin_pw),
                            role="admin",
                            is_active=True,
                        )
                    )
                    tmp_session.commit()
        finally:
            tmp_session.close()
        _schema_initialized = True


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request and ensure cleanup."""
    if not settings.is_sqlite:
        ensure_schema_initialized(engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_database_mode() -> str:
    """Return non-sensitive description of which DB configuration mode is active."""
    url = settings.DATABASE_URL
    if url.startswith("sqlite"):
        return "sqlite"
    if "localhost:5432/apishield_db" in url or "127.0.0.1:5432/apishield_db" in url:
        return "localhost_default"
    return "cloud_configured"


def check_database_connection_detail() -> tuple[bool, str | None]:
    """Execute a lightweight connectivity probe returning (ok, safe_error_type)."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, None
    except Exception as exc:
        return False, type(exc).__name__


def check_database_connection() -> bool:
    """Execute a lightweight connectivity probe against the configured database."""
    ok, _ = check_database_connection_detail()
    return ok
