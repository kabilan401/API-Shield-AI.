"""Automated verification suite for Phase 1 & Phase 2."""

from datetime import timedelta

from sqlalchemy import select

from app.core.security import create_access_token
from app.models.security_event import SecurityEvent


def _register(client, email: str, full_name: str, password: str = "StrongPass123"):
    return client.post(
        "/auth/register",
        json={"email": email, "full_name": full_name, "password": password},
    )


def _login(client, email: str, password: str = "StrongPass123"):
    return client.post("/auth/login", json={"email": email, "password": password})


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_phase1_root_and_health(client):
    root_resp = client.get("/")
    assert root_resp.status_code == 200
    assert root_resp.json()["service"] == "APIShield AI"

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "healthy"
    assert health_resp.json()["database"] == "connected"


def test_register_hashes_password_and_blocks_role_injection(client):
    # Role injection via extra field must be rejected (422).
    bad_resp = client.post(
        "/auth/register",
        json={
            "email": "attacker@example.com",
            "full_name": "Attacker User",
            "password": "StrongPass123",
            "role": "admin",
        },
    )
    assert bad_resp.status_code == 422

    ok_resp = _register(client, "alice@example.com", "Alice Security")
    assert ok_resp.status_code == 201
    data = ok_resp.json()
    assert data["email"] == "alice@example.com"
    assert data["role"] == "user"
    assert "hashed_password" not in data
    assert "password" not in data

    # Duplicate email returns 409.
    dup_resp = _register(client, "alice@example.com", "Alice Duplicate")
    assert dup_resp.status_code == 409


def test_login_jwt_and_me_endpoint(client):
    _register(client, "bob@example.com", "Bob Analyst")

    login_resp = _login(client, "bob@example.com")
    assert login_resp.status_code == 200
    body = login_resp.json()
    assert body["token_type"] == "bearer"
    token = body["access_token"]

    me_resp = client.get("/auth/me", headers=_auth_header(token))
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "bob@example.com"


def test_invalid_missing_and_expired_tokens_are_rejected_and_logged(client, db_session):
    _register(client, "carol@example.com", "Carol User")

    # Missing token.
    assert client.get("/auth/me").status_code == 401

    # Tampered token.
    assert client.get("/auth/me", headers=_auth_header("not.a.valid.jwt")).status_code == 401

    # Expired token.
    expired_token, _, _ = create_access_token(
        subject="1", role="user", expires_delta=timedelta(seconds=-10)
    )
    assert client.get("/auth/me", headers=_auth_header(expired_token)).status_code == 401

    events = list(db_session.scalars(select(SecurityEvent)))
    assert len(events) >= 3
    assert all(e.rule_code == "API2" for e in events)


def test_failed_login_detection_and_temporary_lockout(client, db_session):
    _register(client, "dave@example.com", "Dave User")

    for _ in range(5):
        resp = _login(client, "dave@example.com", password="WrongPassword1")
        assert resp.status_code == 401

    # 6th attempt must return 423 Locked.
    locked_resp = _login(client, "dave@example.com", password="StrongPass123")
    assert locked_resp.status_code == 423

    auth_events = list(
        db_session.scalars(
            select(SecurityEvent).where(SecurityEvent.threat_category == "Broken Authentication")
        )
    )
    assert len(auth_events) >= 6


def test_rbac_bfla_prevention_and_admin_self_lockout_guard(client, admin_user, db_session):
    _register(client, "eve@example.com", "Eve User")
    user_token = _login(client, "eve@example.com").json()["access_token"]
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!").json()["access_token"]

    # Non-admin accessing admin-only endpoint -> 403 + API5 event.
    denied = client.get("/auth/users", headers=_auth_header(user_token))
    assert denied.status_code == 403

    bfla_events = list(db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API5")))
    assert len(bfla_events) == 1

    # Admin can list users.
    allowed = client.get("/auth/users", headers=_auth_header(admin_token))
    assert allowed.status_code == 200
    assert len(allowed.json()) == 2

    # Admin cannot demote or deactivate self.
    assert (
        client.patch(
            f"/auth/users/{admin_user.id}/role",
            json={"role": "user"},
            headers=_auth_header(admin_token),
        ).status_code
        == 400
    )
    assert (
        client.patch(
            f"/auth/users/{admin_user.id}/status",
            json={"is_active": False},
            headers=_auth_header(admin_token),
        ).status_code
        == 400
    )


def test_bola_object_level_authorization(client, admin_user, db_session):
    _register(client, "owner@example.com", "Owner User")
    _register(client, "intruder@example.com", "Intruder User")

    owner_token = _login(client, "owner@example.com").json()["access_token"]
    intruder_token = _login(client, "intruder@example.com").json()["access_token"]
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!").json()["access_token"]

    # Owner creates a private resource.
    create_resp = client.post(
        "/api/resources",
        json={
            "name": "Owner Billing API",
            "description": "Private billing service",
            "environment": "production",
            "sensitivity": "high",
        },
        headers=_auth_header(owner_token),
    )
    assert create_resp.status_code == 201
    resource_id = create_resp.json()["id"]

    # Owner_id injection must fail (422).
    inject_resp = client.post(
        "/api/resources",
        json={"name": "Fake", "owner_id": 999},
        headers=_auth_header(owner_token),
    )
    assert inject_resp.status_code == 422

    # Intruder cannot read, update, or delete owner's resource.
    assert (
        client.get(f"/api/resources/{resource_id}", headers=_auth_header(intruder_token)).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/resources/{resource_id}",
            json={"name": "Hacked"},
            headers=_auth_header(intruder_token),
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/resources/{resource_id}", headers=_auth_header(intruder_token)
        ).status_code
        == 403
    )

    # Intruder listing resources sees only their own (empty).
    assert client.get("/api/resources", headers=_auth_header(intruder_token)).json() == []
    # Intruder cannot request scope=all.
    assert (
        client.get("/api/resources?scope=all", headers=_auth_header(intruder_token)).status_code
        == 403
    )

    # Admin can inspect all resources for auditing.
    assert len(client.get("/api/resources?scope=all", headers=_auth_header(admin_token)).json()) == 1

    # Owner can update and delete their own resource.
    assert (
        client.patch(
            f"/api/resources/{resource_id}",
            json={"name": "Owner Billing API v2"},
            headers=_auth_header(owner_token),
        ).status_code
        == 200
    )
    assert (
        client.delete(f"/api/resources/{resource_id}", headers=_auth_header(owner_token)).status_code
        == 204
    )

    bola_events = list(db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API1")))
    assert len(bola_events) == 3


def test_admin_security_events_endpoint_and_admin_lockout_protection(client, admin_user):
    # 5 failed logins against admin account should NOT permanently lock the admin.
    for _ in range(5):
        resp = _login(client, "admin@apishield.example.com", password="WrongPassword1")
        assert resp.status_code == 401

    admin_login = _login(client, "admin@apishield.example.com", password="AdminPass123!")
    assert admin_login.status_code == 200
    admin_token = admin_login.json()["access_token"]

    events_resp = client.get("/auth/security-events", headers=_auth_header(admin_token))
    assert events_resp.status_code == 200
    assert len(events_resp.json()) >= 5
