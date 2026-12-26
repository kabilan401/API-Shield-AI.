"""Automated verification suite for Phase 4: all 10 OWASP API Security rules."""

from sqlalchemy import select

from app.core.security import hash_password
from app.models.detection_rule import DetectionRule
from app.models.security_event import SecurityEvent
from app.models.user import User


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client, email: str, password: str) -> str:
    resp = client.post("/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_all_10_owasp_rules_seeded_on_startup(client, db_session, admin_user):
    rules = list(db_session.scalars(select(DetectionRule).order_by(DetectionRule.code)))
    codes = {r.code for r in rules}
    assert codes == {f"API{i}" for i in range(1, 11)}

    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")
    resp = client.get("/api/threats/rules", headers=_auth_header(admin_token))
    assert resp.status_code == 200
    assert len(resp.json()) == 10


def test_api3_bopla_extra_field_injection_logged(client, db_session):
    resp = client.post(
        "/auth/register",
        json={
            "email": "bopla@example.com",
            "full_name": "BOPLA Tester",
            "password": "StrongPass123",
            "role": "admin",
            "is_active": True,
        },
    )
    assert resp.status_code == 422

    events = list(
        db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API3"))
    )
    assert len(events) == 1
    assert "role" in events[0].detection_reason


def test_api4_rate_burst_and_oversized_payload_detection(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    # Lower API4 threshold temporarily via admin API to keep test fast.
    patch_resp = client.patch(
        "/api/threats/rules/API4",
        json={
            "threshold_config": {
                "max_requests_per_minute": 4,
                "max_request_bytes": 500,
                "dedup_seconds": 0,
            }
        },
        headers=_auth_header(admin_token),
    )
    assert patch_resp.status_code == 200

    # Trigger oversized payload (> 500 bytes).
    big_desc = "A" * 700
    client.post(
        "/api/resources",
        json={"name": "Big Asset", "description": big_desc},
        headers=_auth_header(admin_token),
    )

    # Trigger request burst (> 4 requests in 60s).
    for _ in range(5):
        client.get("/")

    api4_events = list(
        db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API4"))
    )
    reasons = " ".join(ev.detection_reason for ev in api4_events)
    assert "Oversized request payload" in reasons
    assert "Excessive request rate" in reasons


def test_api6_sensitive_business_flow_abuse_detection(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    for idx in range(6):
        resp = client.post(
            "/api/security-checks/sensitive-flow",
            json={"flow_name": "otp_request", "reference_id": f"ref-{idx}"},
            headers=_auth_header(admin_token),
        )
        assert resp.status_code == 200

    # 6th call exceeds default threshold of 5/min.
    assert resp.json()["abuse_detected"] is True
    api6_events = list(
        db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API6"))
    )
    assert len(api6_events) >= 1


def test_api7_ssrf_validation_blocks_internal_targets_without_network(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    unsafe_urls = [
        "http://127.0.0.1:8000/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:5432/",
        "http://10.0.0.5/internal",
        "file:///etc/passwd",
        "http://2130706433/",
    ]
    for url in unsafe_urls:
        resp = client.post(
            "/api/security-checks/validate-url",
            json={"url": url},
            headers=_auth_header(admin_token),
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["is_safe"] is False
        assert body["rule_code"] == "API7"
        assert body["risk_score"] == 90

    safe_resp = client.post(
        "/api/security-checks/validate-url",
        json={"url": "https://api.example.com/v1/status"},
        headers=_auth_header(admin_token),
    )
    assert safe_resp.status_code == 200
    assert safe_resp.json()["is_safe"] is True

    api7_events = list(
        db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API7"))
    )
    assert len(api7_events) == len(unsafe_urls)


def test_api8_security_headers_probe_detection_and_config_audit(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    # Verify security headers on normal and auth responses.
    root_resp = client.get("/")
    assert root_resp.headers.get("x-content-type-options") == "nosniff"
    assert root_resp.headers.get("x-frame-options") == "DENY"
    assert root_resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"

    me_resp = client.get("/auth/me", headers=_auth_header(admin_token))
    assert me_resp.headers.get("cache-control") == "no-store"

    # Probe sensitive config path (/.env).
    assert client.get("/.env").status_code == 404
    api8_events = list(
        db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API8"))
    )
    assert len(api8_events) == 1

    # Config audit is admin-only.
    audit_resp = client.get("/api/security-checks/config-audit", headers=_auth_header(admin_token))
    assert audit_resp.status_code == 200
    assert audit_resp.json()["passed"] >= 4


def test_api10_unsafe_upstream_payload_validation(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    bad_resp = client.post(
        "/api/security-checks/validate-upstream",
        json={
            "provider": "mock-payment-partner",
            "payload": {
                "status": "ok",
                "message": "<script>alert(1)</script>",
                "unexpected_admin_flag": True,
            },
        },
        headers=_auth_header(admin_token),
    )
    assert bad_resp.status_code == 200
    bad_body = bad_resp.json()
    assert bad_body["is_safe"] is False
    assert bad_body["rule_code"] == "API10"
    assert len(bad_body["violations"]) >= 2

    good_resp = client.post(
        "/api/security-checks/validate-upstream",
        json={
            "provider": "mock-payment-partner",
            "payload": {"status": "ok", "code": 200, "message": "Verified"},
        },
        headers=_auth_header(admin_token),
    )
    assert good_resp.status_code == 200
    assert good_resp.json()["is_safe"] is True

    api10_events = list(
        db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API10"))
    )
    assert len(api10_events) == 1


def test_threats_query_summary_rule_toggle_and_rbac(client, db_session, admin_user):
    user = User(
        email="viewer@apishield.example.com",
        full_name="Standard Viewer",
        hashed_password=hash_password("ViewerPass123!"),
        role="user",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")
    user_token = _login(client, "viewer@apishield.example.com", "ViewerPass123!")

    # Standard user cannot access threat analytics or modify rules.
    assert client.get("/api/threats", headers=_auth_header(user_token)).status_code == 403
    assert client.get("/api/threats/summary", headers=_auth_header(user_token)).status_code == 403
    assert (
        client.patch(
            "/api/threats/rules/API9",
            json={"is_enabled": False},
            headers=_auth_header(user_token),
        ).status_code
        == 403
    )

    # Admin disables API9 -> subsequent 404 should not generate API9 event.
    assert (
        client.patch(
            "/api/threats/rules/API9",
            json={"is_enabled": False},
            headers=_auth_header(admin_token),
        ).status_code
        == 200
    )
    assert client.get("/api/no-alert-shadow").status_code == 404
    api9_events = list(
        db_session.scalars(
            select(SecurityEvent).where(
                SecurityEvent.rule_code == "API9",
                SecurityEvent.endpoint == "/api/no-alert-shadow",
            )
        )
    )
    assert api9_events == []

    # Threat summary returns live aggregations.
    client.post(
        "/api/security-checks/validate-url",
        json={"url": "http://127.0.0.1/secret"},
        headers=_auth_header(admin_token),
    )
    summary = client.get("/api/threats/summary", headers=_auth_header(admin_token)).json()
    assert summary["total_events"] >= 2
    assert summary["severity_breakdown"]["critical"] >= 1
    assert any(item["rule_code"] == "API7" for item in summary["by_rule"])
