"""Safe, controlled local demo traffic simulator for IISF presentation.

Targets ONLY local APIShield AI (http://127.0.0.1:8000) to populate live
PostgreSQL telemetry across normal requests, OWASP API rules (API1-API10),
Isolation Forest predictions, risk scores, and incidents.

Usage:
    cd backend
    ..\\.venv\\Scripts\\python.exe scripts\\simulate_demo_traffic.py
"""

import os
import sys
from pathlib import Path

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx

from app.core.config import settings

BASE_URL = os.environ.get("APISHIELD_DEMO_URL", "http://127.0.0.1:8000").rstrip("/")


def main() -> None:
    if not (
        BASE_URL.startswith("http://127.0.0.1")
        or BASE_URL.startswith("http://localhost")
    ):
        raise SystemExit(
            f"Refusing to run simulator against non-local host: {BASE_URL}. "
            "Only localhost / 127.0.0.1 targets are permitted."
        )

    client = httpx.Client(base_url=BASE_URL, trust_env=False, timeout=10.0)
    try:
        # 1) Verify backend health.
        health = client.get("/health")
        if health.status_code != 200:
            raise SystemExit(
                f"Backend health check failed ({health.status_code}). "
                "Start FastAPI first (e.g. .\\start_apishield.ps1)."
            )
        print(f"[OK] Backend healthy: {health.json()}")

        # 2) Authenticate as seeded admin.
        login = client.post(
            "/auth/login",
            json={
                "email": settings.SEED_ADMIN_EMAIL,
                "password": settings.SEED_ADMIN_PASSWORD,
            },
        )
        if login.status_code != 200:
            raise SystemExit(
                f"Admin login failed ({login.status_code}). "
                "Run scripts/seed_users.py first or verify backend/.env."
            )
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        print(f"[OK] Signed in as {settings.SEED_ADMIN_EMAIL}")

        # 3) Normal baseline traffic.
        for _ in range(4):
            client.get("/", headers={"User-Agent": "IISF-Demo-Client/1.0"})
            client.get("/auth/me", headers=headers)
        print("[OK] Generated normal baseline API traffic (2xx).")

        # 4) API9 - Shadow / undocumented endpoint probes & disallowed method.
        for path in ("/api/shadow-v1/export", "/api/legacy/42", "/api/internal-debug"):
            client.get(path, headers={"User-Agent": "IISF-Demo-Recon/1.0"})
        client.delete("/auth/login")
        print("[OK] Triggered API9 (shadow endpoints & 405 method mismatch).")

        # 5) API8 - Sensitive config path probe.
        client.get("/.env")
        client.get("/.git/config")
        print("[OK] Triggered API8 (config reconnaissance probes).")

        # 6) API3 - BOPLA mass-assignment attempt.
        client.post(
            "/auth/register",
            json={
                "email": "bopla.demo@apishield.example.com",
                "full_name": "Demo BOPLA",
                "password": "StrongPass123",
                "role": "admin",
                "is_active": True,
            },
        )
        print("[OK] Triggered API3 (BOPLA extra-field injection).")

        # 7) API2 - Invalid JWT token probe.
        client.get("/auth/me", headers={"Authorization": "Bearer invalid.tampered.token"})
        print("[OK] Triggered API2 (invalid JWT detection).")

        # 8) API7 - Safe static SSRF URL checks (no outbound requests made).
        for test_url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal-admin",
            "https://api.example.com/public/health",
        ):
            client.post("/api/security-checks/validate-url", json={"url": test_url}, headers=headers)
        print("[OK] Triggered API7 (static SSRF validation checks).")

        # 9) API10 - Simulated unsafe upstream payload check.
        client.post(
            "/api/security-checks/validate-upstream",
            json={
                "provider": "mock-payment-partner",
                "payload": {
                    "status": "ok",
                    "message": "<script>alert('demo')</script>",
                    "unexpected_role_override": "admin",
                },
            },
            headers=headers,
        )
        print("[OK] Triggered API10 (unsafe upstream payload validation).")

        # 10) API6 - Sensitive business flow burst (6 rapid calls > threshold 5).
        for idx in range(6):
            client.post(
                "/api/security-checks/sensitive-flow",
                json={"flow_name": "otp_request", "reference_id": f"iisf-demo-{idx}"},
                headers=headers,
            )
        print("[OK] Triggered API6 (sensitive business flow burst).")

        # 11) AI Anomaly Detection - Normal + Anomalous Isolation Forest runs.
        normal_ai = client.post(
            "/api/ai/analyze",
            json={
                "source_ip": "10.20.0.15",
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
            headers=headers,
        )
        anom_ai = client.post(
            "/api/ai/analyze",
            json={
                "source_ip": "203.0.113.99",
                "features": {
                    "requests_per_minute": 175,
                    "failed_auth_attempts": 28,
                    "request_size_bytes": 185000,
                    "response_time_ms": 410,
                    "error_rate": 0.88,
                    "endpoint_access_frequency": 52,
                    "unique_endpoints_ratio": 0.92,
                },
            },
            headers=headers,
        )
        print(
            f"[OK] AI predictions saved -> normal_score={normal_ai.json().get('anomaly_score')}, "
            f"anomaly_score={anom_ai.json().get('anomaly_score')}"
        )

        # 12) Print consolidated live summary.
        summary = client.get("/api/reports/summary?window_minutes=60", headers=headers).json()
        print("\n=== Live Dashboard Summary ===")
        print(f"Total requests : {summary['traffic']['total_requests']}")
        print(f"Threat events  : {summary['threats']['total_events']}")
        print(f"Incidents      : {summary['incidents']['total_incidents']}")
        print(f"Undoc APIs     : {summary['inventory']['undocumented_count']}")
        print(f"AI anomalies   : {summary['ai_anomaly']['prediction_summary']['anomalies_detected']}")
        print("\nRefresh http://localhost:5173 to inspect the populated SOC dashboard.")
    finally:
        client.close()


if __name__ == "__main__":
    main()
