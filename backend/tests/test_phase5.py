"""Automated verification suite for Phase 5: Isolation Forest AI anomaly detection."""

from sqlalchemy import select

from app.core.security import hash_password
from app.models.api_request import ApiRequest
from app.models.model_prediction import ModelPrediction
from app.models.user import User


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _login(client, email: str, password: str) -> str:
    resp = client.post("/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_ai_model_status_and_training_metrics(client, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    train_resp = client.post(
        "/api/ai/train",
        json={"contamination": 0.05, "include_db_traffic": False, "random_state": 42},
        headers=_auth_header(admin_token),
    )
    assert train_resp.status_code == 200
    status = train_resp.json()
    assert status["is_trained"] is True
    assert status["model_name"] == "IsolationForest"
    assert status["training_samples"] == 800
    assert status["validation_samples"] == 320
    assert len(status["feature_names"]) == 7

    metrics = status["evaluation_metrics"]
    assert metrics is not None
    assert metrics["roc_auc"] >= 0.90
    assert metrics["recall"] >= 0.85
    assert metrics["precision"] >= 0.70

    # Disclaimer must explicitly acknowledge AI complements rules.
    assert "cannot independently" in status["disclaimer"].lower()

    get_resp = client.get("/api/ai/model-status", headers=_auth_header(admin_token))
    assert get_resp.status_code == 200
    assert get_resp.json()["is_trained"] is True


def test_ai_analyze_manual_normal_vs_anomalous_and_persists_prediction(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    # Normal baseline-like traffic snapshot.
    normal_resp = client.post(
        "/api/ai/analyze",
        json={
            "source_ip": "10.10.0.10",
            "features": {
                "requests_per_minute": 8,
                "failed_auth_attempts": 0,
                "request_size_bytes": 620,
                "response_time_ms": 40,
                "error_rate": 0.02,
                "endpoint_access_frequency": 4,
                "unique_endpoints_ratio": 0.35,
            },
        },
        headers=_auth_header(admin_token),
    )
    assert normal_resp.status_code == 200
    normal_body = normal_resp.json()
    assert normal_body["is_anomaly"] is False
    assert 0.0 <= normal_body["anomaly_score"] <= 1.0

    # Highly anomalous credential-stuffing / burst snapshot.
    anom_resp = client.post(
        "/api/ai/analyze",
        json={
            "source_ip": "203.0.113.99",
            "features": {
                "requests_per_minute": 180,
                "failed_auth_attempts": 35,
                "request_size_bytes": 195000,
                "response_time_ms": 480,
                "error_rate": 0.92,
                "endpoint_access_frequency": 60,
                "unique_endpoints_ratio": 0.95,
            },
        },
        headers=_auth_header(admin_token),
    )
    assert anom_resp.status_code == 200
    anom_body = anom_resp.json()
    assert anom_body["is_anomaly"] is True
    assert anom_body["anomaly_score"] > normal_body["anomaly_score"]
    assert len(anom_body["top_deviations"]) == 3
    assert "anomalous" in anom_body["explanation"].lower()

    preds = list(db_session.scalars(select(ModelPrediction)))
    assert len(preds) == 2


def test_ai_analyze_live_db_traffic_updates_api_request_score(client, db_session, admin_user):
    admin_token = _login(client, "admin@apishield.example.com", "AdminPass123!")

    # Generate live traffic rows.
    client.get("/")
    client.get("/api/nonexistent-ml-probe")

    analyze_resp = client.post(
        "/api/ai/analyze",
        json={"source_ip": "testclient", "window_minutes": 5},
        headers=_auth_header(admin_token),
    )
    assert analyze_resp.status_code == 200
    body = analyze_resp.json()
    assert body["source_ip"] == "testclient"
    assert body["features"]["requests_per_minute"] > 0

    probe_req = db_session.scalar(
        select(ApiRequest)
        .where(ApiRequest.path == "/api/nonexistent-ml-probe")
        .order_by(ApiRequest.id.desc())
        .limit(1)
    )
    assert probe_req is not None
    assert probe_req.anomaly_score is not None

    list_resp = client.get("/api/ai/predictions", headers=_auth_header(admin_token))
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1


def test_ai_endpoints_enforce_rbac(client, db_session, admin_user):
    standard_user = User(
        email="stdai@apishield.example.com",
        full_name="Standard AI User",
        hashed_password=hash_password("StdPass123!"),
        role="user",
        is_active=True,
    )
    analyst = User(
        email="analystai@apishield.example.com",
        full_name="Analyst AI User",
        hashed_password=hash_password("AnalystPass123!"),
        role="analyst",
        is_active=True,
    )
    db_session.add_all([standard_user, analyst])
    db_session.commit()

    user_token = _login(client, "stdai@apishield.example.com", "StdPass123!")
    analyst_token = _login(client, "analystai@apishield.example.com", "AnalystPass123!")

    # Standard user blocked from all AI endpoints.
    assert client.get("/api/ai/model-status", headers=_auth_header(user_token)).status_code == 403
    assert client.post("/api/ai/analyze", json={}, headers=_auth_header(user_token)).status_code == 403
    assert client.post("/api/ai/train", json={}, headers=_auth_header(user_token)).status_code == 403

    # Analyst can read status/analyze/predictions, cannot retrain.
    assert client.get("/api/ai/model-status", headers=_auth_header(analyst_token)).status_code == 200
    assert client.post("/api/ai/train", json={}, headers=_auth_header(analyst_token)).status_code == 403
