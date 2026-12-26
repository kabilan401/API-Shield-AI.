"""Automated verification suite for Phase 3: API Traffic Monitoring & Inventory."""

from sqlalchemy import select

from app.core.security import hash_password
from app.models.api_endpoint import ApiEndpoint
from app.models.api_request import ApiRequest
from app.models.security_event import SecurityEvent
from app.models.user import User


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client, email: str, password: str) -> str:
    resp = client.post("/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_startup_sync_discovers_documented_endpoints_and_security_metadata(client, db_session):
    endpoints = list(db_session.scalars(select(ApiEndpoint)))
    assert len(endpoints) >= 14

    by_key = {(ep.path, ep.method): ep for ep in endpoints}
    assert ("/", "GET") in by_key
    assert by_key[("/", "GET")].is_documented is True
    assert by_key[("/", "GET")].requires_auth is False

    assert ("/auth/users", "GET") in by_key
    assert by_key[("/auth/users", "GET")].requires_auth is True
    assert by_key[("/auth/users", "GET")].expected_role == "admin"

    assert ("/api/traffic", "GET") in by_key
    assert by_key[("/api/traffic", "GET")].expected_role == "admin,analyst"

    assert ("/api/inventory/{endpoint_id}", "GET") in by_key
    assert by_key[("/api/inventory/{endpoint_id}", "GET")].requires_auth is True

    # Excluded doc paths must not be recorded in inventory.
    assert ("/openapi.json", "GET") not in by_key
    assert ("/docs", "GET") not in by_key


def test_traffic_middleware_records_metadata_and_user_id(client, db_session, admin_user):
    # Excluded path should not create a traffic log.
    assert client.get("/openapi.json").status_code == 200
    assert list(db_session.scalars(select(ApiRequest))) == []

    # Generate monitored requests.
    assert client.get("/", headers={"User-Agent": "APIShield-Test/1.0"}).status_code == 200
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")
    assert (
        client.get(
            "/auth/me",
            headers={**_auth_header(admin_token), "User-Agent": "APIShield-Test/1.0"},
        ).status_code
        == 200
    )

    logs = list(db_session.scalars(select(ApiRequest).order_by(ApiRequest.id.asc())))
    assert len(logs) == 3

    root_log, login_log, me_log = logs
    assert root_log.path == "/"
    assert root_log.method == "GET"
    assert root_log.status_code == 200
    assert root_log.user_agent == "APIShield-Test/1.0"
    assert root_log.response_time_ms >= 0.0
    assert root_log.endpoint_id is not None

    assert login_log.path == "/auth/login"
    assert login_log.method == "POST"
    assert login_log.request_size_bytes > 0

    assert me_log.path == "/auth/me"
    assert me_log.user_id == admin_user.id


def test_undocumented_endpoint_and_disallowed_method_detection(client, db_session):
    # Access an undocumented endpoint with numeric & UUID segments.
    r1 = client.get("/api/legacy/98765")
    assert r1.status_code == 404
    r2 = client.get("/api/legacy/550e8400-e29b-41d4-a716-446655440000")
    assert r2.status_code == 404
    r3 = client.get("/api/secret-debug")
    assert r3.status_code == 404

    # Access a documented route with an unexpected HTTP method (405).
    r4 = client.delete("/auth/login")
    assert r4.status_code == 405

    undoc_endpoints = list(
        db_session.scalars(select(ApiEndpoint).where(ApiEndpoint.is_documented.is_(False)))
    )
    undoc_keys = {(ep.path, ep.method): ep for ep in undoc_endpoints}

    assert ("/api/legacy/{id}", "GET") in undoc_keys
    assert ("/api/legacy/{uuid}", "GET") in undoc_keys
    assert ("/api/secret-debug", "GET") in undoc_keys
    assert ("/auth/login", "DELETE") in undoc_keys
    assert undoc_keys[("/api/secret-debug", "GET")].unexpected_access_count == 1
    assert undoc_keys[("/auth/login", "DELETE")].unexpected_access_count == 1

    # Raw paths remain preserved in api_requests.
    raw_paths = {row.path for row in db_session.scalars(select(ApiRequest))}
    assert "/api/legacy/98765" in raw_paths
    assert "/api/legacy/550e8400-e29b-41d4-a716-446655440000" in raw_paths

    # API9 security events recorded for undocumented and 405 hits.
    api9_events = list(db_session.scalars(select(SecurityEvent).where(SecurityEvent.rule_code == "API9")))
    assert len(api9_events) == 4


def test_traffic_and_inventory_endpoints_filtering_summary_and_rbac(client, db_session, admin_user):
    analyst = User(
        email="analyst@apishield.example.com",
        full_name="Test Analyst",
        hashed_password=hash_password("AnalystPass123!"),
        role="analyst",
        is_active=True,
    )
    standard_user = User(
        email="user@apishield.example.com",
        full_name="Standard User",
        hashed_password=hash_password("UserPass123!"),
        role="user",
        is_active=True,
    )
    db_session.add_all([analyst, standard_user])
    db_session.commit()

    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")
    analyst_token = _login(client, "analyst@apishield.example.com", "AnalystPass123!")
    user_token = _login(client, "user@apishield.example.com", "UserPass123!")

    # Create mix of 2xx and 4xx traffic.
    assert client.get("/").status_code == 200
    assert client.get("/api/shadow-route").status_code == 404

    # Standard user is blocked from monitoring and inventory routes.
    assert client.get("/api/traffic", headers=_auth_header(user_token)).status_code == 403
    assert client.get("/api/traffic/summary", headers=_auth_header(user_token)).status_code == 403
    assert client.get("/api/inventory", headers=_auth_header(user_token)).status_code == 403

    # Analyst can read traffic & inventory, but cannot mutate inventory.
    traffic_resp = client.get(
        "/api/traffic?status_class=4xx&limit=10",
        headers=_auth_header(analyst_token),
    )
    assert traffic_resp.status_code == 200
    traffic_body = traffic_resp.json()
    assert traffic_body["total"] >= 1
    assert all(400 <= item["status_code"] <= 499 for item in traffic_body["items"])

    summary_resp = client.get(
        "/api/traffic/summary?window_minutes=60",
        headers=_auth_header(analyst_token),
    )
    assert summary_resp.status_code == 200
    summary = summary_resp.json()
    assert summary["window_requests"] >= 5
    assert summary["status_breakdown"]["s2xx"] >= 4
    assert summary["status_breakdown"]["s4xx"] >= 1
    assert len(summary["top_endpoints"]) >= 1
    assert len(summary["traffic_timeline"]) >= 1

    assert client.post("/api/inventory/sync", headers=_auth_header(analyst_token)).status_code == 403

    # Admin can inspect inventory, sync, and update metadata.
    inv_resp = client.get(
        "/api/inventory?is_documented=false",
        headers=_auth_header(admin_token),
    )
    assert inv_resp.status_code == 200
    inv_data = inv_resp.json()
    assert inv_data["summary"]["undocumented_count"] >= 1
    shadow_item = next(
        item for item in inv_data["items"] if item["path"] == "/api/shadow-route"
    )

    detail_resp = client.get(
        f"/api/inventory/{shadow_item['id']}",
        headers=_auth_header(admin_token),
    )
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["total_logged_requests"] == 1
    assert detail["error_count"] == 1
    assert detail["status_code_breakdown"] == {"404": 1}

    patch_resp = client.patch(
        f"/api/inventory/{shadow_item['id']}",
        json={"is_documented": True, "expected_role": "admin"},
        headers=_auth_header(admin_token),
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["is_documented"] is True
    assert patch_resp.json()["expected_role"] == "admin"

    sync_resp = client.post("/api/inventory/sync", headers=_auth_header(admin_token))
    assert sync_resp.status_code == 200
    assert sync_resp.json()["discovered_total"] >= 14
