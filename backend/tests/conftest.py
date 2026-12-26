"""Pytest configuration using an isolated SQLite database for Phase 2 tests."""

import os
import sys
from pathlib import Path

# Use SQLAlchemy pure-Python mode on Windows environments blocking unsigned .pyd extensions.
os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

# Configure deterministic test environment before importing app modules.
os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-at-least-32-chars-long-123456")
os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.core.security import hash_password  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.user import User  # noqa: E402

TEST_ENGINE = create_engine(
    "sqlite+pysqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(bind=TEST_ENGINE, autocommit=False, autoflush=False)


@pytest.fixture()
def db_session():
    Base.metadata.create_all(bind=TEST_ENGINE)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=TEST_ENGINE)


@pytest.fixture()
def client(db_session, monkeypatch):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    # Direct TrafficMonitoringMiddleware & startup inventory sync to the isolated test DB.
    app.state.session_factory = TestingSessionLocal

    # Reset in-memory prevention policy & rate limiter per test for deterministic isolation.
    from app.services.prevention import policy

    policy.reset_rate_limiter()
    policy.update(
        {
            "rate_limit_enabled": True,
            "rate_limit_per_minute": 120,
            "auto_block_enabled": True,
            "auto_block_risk_threshold": 85,
            "auto_block_duration_minutes": 15,
            "incident_risk_threshold": 60,
            "protected_ips": ["127.0.0.1", "::1", "testclient"],
        }
    )

    # Ensure /health probes the in-memory test DB cleanly.
    import app.api.routes.health as health_module

    monkeypatch.setattr(health_module, "check_database_connection_detail", lambda: (True, None))

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    if hasattr(app.state, "session_factory"):
        delattr(app.state, "session_factory")


@pytest.fixture()
def admin_user(db_session):
    user = User(
        email="admin@apishield.example.com",
        full_name="Test Admin",
        hashed_password=hash_password("AdminPass123!"),
        role="admin",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user
