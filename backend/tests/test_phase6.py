"""Automated verification suite for Phase 6: Risk, Prevention, Incidents & Reports."""

from sqlalchemy import select

from app.core.security import hash_password
from app.models.blocked_ip import BlockedIP
from app.models.incident import Incident
from app.models.user import User
from app.services.prevention import block_ip_address, policy


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client, email: str, password: str) -> str:
    resp = client.post("/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_risk_scoring_levels_and_factor_explanations(client, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    # Trigger API7 (SSRF critical risk 90) and AI anomaly analysis.
    client.post(
        "/api/security-checks/validate-url",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
        headers=_auth_header(admin_token),
    )
    client.post(
        "/api/ai/analyze",
        json={
            "source_ip": "testclient",
            "features": {
                "requests_per_minute": 190,
                "failed_auth_attempts": 30,
                "request_size_bytes": 180000,
                "response_time_ms": 420,
                "error_rate": 0.9,
                "endpoint_access_frequency": 50,
                "unique_endpoints_ratio": 0.95,
            },
        },
        headers=_auth_header(admin_token),
    )

    assess_resp = client.get(
        "/api/risk/assess?source_ip=testclient&window_minutes=60",
        headers=_auth_header(admin_token),
    )
    assert assess_resp.status_code == 200
    data = assess_resp.json()
    assert 0 <= data["risk_score"] <= 100
    assert data["risk_level"] in ("medium", "high", "critical")
    assert len(data["factors"]) >= 2
    assert "Risk score" in data["explanation"]

    summary_resp = client.get("/api/risk/summary", headers=_auth_header(admin_token))
    assert summary_resp.status_code == 200
    assert len(summary_resp.json()["top_risky_ips"]) >= 1


def test_auto_incident_creation_and_resolution_workflow(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    # Trigger critical API7 event -> auto-creates incident (and skips auto-blocking protected IP).
    ssrf_resp = client.post(
        "/api/security-checks/validate-url",
        json={"url": "http://127.0.0.1:8000/internal"},
        headers=_auth_header(admin_token),
    )
    assert ssrf_resp.status_code == 200
    assert ssrf_resp.json()["is_safe"] is False

    list_resp = client.get("/api/incidents", headers=_auth_header(admin_token))
    assert list_resp.status_code == 200
    body = list_resp.json()
    assert body["total"] >= 1
    assert body["status_counts"]["open"] >= 1

    incident = body["items"][0]
    assert incident["incident_uid"].startswith("INC-")
    assert incident["threat_category"] == "Server-Side Request Forgery"

    # Retrieve by UID.
    get_resp = client.get(
        f"/api/incidents/{incident['incident_uid']}",
        headers=_auth_header(admin_token),
    )
    assert get_resp.status_code == 200

    # Analyst/Admin resolves incident.
    patch_resp = client.patch(
        f"/api/incidents/{incident['id']}",
        json={
            "status": "resolved",
            "assigned_to_id": admin_user.id,
            "resolution_notes": "Verified blocked SSRF target in staging audit.",
        },
        headers=_auth_header(admin_token),
    )
    assert patch_resp.status_code == 200
    resolved = patch_resp.json()
    assert resolved["status"] == "resolved"
    assert resolved["resolved_at"] is not None
    assert resolved["assigned_to_id"] == admin_user.id


def test_manual_block_unblock_self_lockout_guard_and_auto_block(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    # Admin cannot manually block their own active IP.
    self_block = client.post(
        "/api/blocked-ips",
        json={"ip_address": "testclient", "reason": "Self block test", "duration_minutes": 10},
        headers=_auth_header(admin_token),
    )
    assert self_block.status_code == 400

    # Manual block of external test IP succeeds.
    block_resp = client.post(
        "/api/blocked-ips",
        json={
            "ip_address": "203.0.113.55",
            "reason": "Repeated API abuse simulation",
            "duration_minutes": 30,
        },
        headers=_auth_header(admin_token),
    )
    assert block_resp.status_code == 201
    assert block_resp.json()["is_active"] is True

    # Auto-block works for unprotected IPs, skips protected IPs.
    assert (
        block_ip_address(
            db_session,
            ip_address="127.0.0.1",
            reason="Should be guarded",
            is_automated=True,
        )
        is None
    )
    auto_rec = block_ip_address(
        db_session,
        ip_address="198.51.100.77",
        reason="Auto-block test",
        is_automated=True,
    )
    assert auto_rec is not None
    assert auto_rec.is_active is True

    # Unblock via admin endpoint.
    unblock_resp = client.delete(
        "/api/blocked-ips/203.0.113.55",
        headers=_auth_header(admin_token),
    )
    assert unblock_resp.status_code == 200
    assert unblock_resp.json()["is_active"] is False
    assert unblock_resp.json()["unblocked_by_id"] == admin_user.id


def test_middleware_rejects_blocked_ip_and_enforces_rate_limit(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    # Lower rate limit via admin settings endpoint.
    cfg_resp = client.patch(
        "/api/prevention/settings",
        json={"rate_limit_enabled": True, "rate_limit_per_minute": 5},
        headers=_auth_header(admin_token),
    )
    assert cfg_resp.status_code == 200
    assert cfg_resp.json()["rate_limit_per_minute"] == 5

    # Exhaust sliding window and confirm HTTP 429 + incident.
    statuses = [client.get("/").status_code for _ in range(7)]
    assert 429 in statuses

    # Reset limiter & verify active IP block returns HTTP 403.
    policy.reset_rate_limiter()
    policy.update({"rate_limit_per_minute": 120})
    db_session.add(
        BlockedIP(
            ip_address="testclient",
            reason="Simulated active block",
            blocked_by="manual-test",
            is_active=True,
        )
    )
    db_session.commit()

    blocked_resp = client.get("/")
    assert blocked_resp.status_code == 403
    assert "temporarily blocked" in blocked_resp.json()["detail"].lower()

    # /health stays accessible for uptime monitoring.
    assert client.get("/health").status_code == 200


def test_reports_summary_and_phase6_rbac(client, db_session, admin_user):
    user = User(
        email="std6@apishield.example.com",
        full_name="Standard Phase 6 User",
        hashed_password=hash_password("StdPass123!"),
        role="user",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")
    user_token = _login(client, "std6@apishield.example.com", "StdPass123!")

    # Standard user cannot access Phase 6 SOC endpoints.
    assert client.get("/api/risk/summary", headers=_auth_header(user_token)).status_code == 403
    assert client.get("/api/blocked-ips", headers=_auth_header(user_token)).status_code == 403
    assert client.get("/api/incidents", headers=_auth_header(user_token)).status_code == 403
    assert client.get("/api/reports/summary", headers=_auth_header(user_token)).status_code == 403
    assert (
        client.get("/api/prevention/settings", headers=_auth_header(user_token)).status_code == 403
    )

    # Admin receives live consolidated report.
    client.post(
        "/api/security-checks/validate-url",
        json={"url": "http://10.0.0.1/secret"},
        headers=_auth_header(admin_token),
    )
    report_resp = client.get("/api/reports/summary", headers=_auth_header(admin_token))
    assert report_resp.status_code == 200
    rep = report_resp.json()
    for section in ("traffic", "threats", "risk", "prevention", "inventory", "incidents", "ai_anomaly"):
        assert section in rep
    assert rep["incidents"]["total_incidents"] >= 1
    assert rep["threats"]["total_events"] >= 1
    assert rep["inventory"]["documented_count"] >= 30
