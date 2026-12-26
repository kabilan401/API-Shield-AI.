# APIShield AI — System Architecture & Technical Documentation

## 1. Overview
**APIShield AI** is an AI-powered API abuse detection and prevention platform designed for real-time monitoring, deterministic OWASP API Security Top 10 rule enforcement, behavioral machine learning anomaly detection, explainable 0–100 risk scoring, automated prevention, and SOC incident management.

## 2. High-Level Architecture

```mermaid
flowchart LR
    Client["Client / Postman / React SOC"] --> CORS["CORS Middleware"]
    CORS --> SecHdr["SecurityHeadersMiddleware (API8)"]
    SecHdr --> Prev["PreventionMiddleware (IP Block 403 / Rate Limit 429)"]
    Prev --> Mon["TrafficMonitoringMiddleware"]
    Mon --> FastAPI["FastAPI Routes (Auth, Resources, SOC APIs)"]
    FastAPI --> DB[("PostgreSQL: apishield_db")]
    Mon --> Rules["Rule-Based Detection Engine (API1-API10)"]
    Rules --> DB
    FastAPI --> ML["Isolation Forest Engine (7 Traffic Features)"]
    ML --> DB
    Rules --> Risk["Risk Engine (0-100 Explainable Score)"]
    ML --> Risk
    Risk --> Inc["Incident Generator & Auto-Block Guard"]
    Inc --> DB
```

### Middleware Execution Order
1. **CORS Middleware** — Strict explicit origin allowlist (`ALLOWED_ORIGINS`), never wildcard with credentials.
2. **SecurityHeadersMiddleware (`API8`)** — Sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store` on `/auth/*`.
3. **PreventionMiddleware** — Rejects actively blocked IPs (`HTTP 403`) and sliding-window rate-limit abusers (`HTTP 429`) while exempting `/health` and OpenAPI docs and protecting admin/local IPs (`protected_ips`).
4. **TrafficMonitoringMiddleware** — Pure ASGI logger recording IP, method, path, status, latency, request size, user agent, and authenticated user ID into `api_requests`, updating `api_endpoints`, and triggering passive inline rules (`API4`, `API6`, `API8`, `API9`). **Never logs passwords, JWT tokens, cookies, or request bodies.**

## 3. PostgreSQL Database Schema (`apishield_db`)

Managed with SQLAlchemy 2.x ORM and Alembic migration `0001_initial_phase2`.

| Table | Purpose | Key Indexes / Relations |
|---|---|---|
| `users` | Accounts, bcrypt hashes, RBAC role, lockout tracking | Unique `email`, `role` |
| `protected_resources` | User-owned assets for BOLA ownership checks | FK `owner_id -> users.id`, `(owner_id, name)` |
| `api_endpoints` | Documented & shadow endpoint inventory | Unique `(path, method)` |
| `api_requests` | Monitored HTTP traffic metadata & risk/anomaly scores | FK `endpoint_id`, FK `user_id`, `source_ip`, `timestamp`, `risk_score`, `is_blocked` |
| `detection_rules` | Seeded OWASP `API1`–`API10` definitions & thresholds | Unique `code` |
| `security_events` | Detailed threat detection records | FK `user_id`, FK `api_request_id`, `rule_code`, `severity`, `source_ip` |
| `incidents` | Deduplicated SOC incidents (`INC-YYYYMMDD-XXXXXX`) | Unique `incident_uid`, FK `assigned_to_id`, `status`, `severity` |
| `blocked_ips` | Active/expired/released IP blocklist | Unique `ip_address`, FK `unblocked_by_id`, `is_active` |
| `model_predictions` | Isolation Forest anomaly outputs & feature snapshots | FK `api_request_id`, `source_ip`, `is_anomaly` |

## 4. OWASP API Security Top 10 Mapping

| Code | Threat | Detection / Prevention Mechanism |
|---|---|---|
| `API1` | BOLA | Ownership verification on `/api/resources/{id}` (`403` + `API1` event) |
| `API2` | Broken Authentication | bcrypt (`rounds=12`), strict JWT claims, timing equalization, failed-login tracking, lockout (`423`) with admin lockout guard |
| `API3` | BOPLA | `extra="forbid"` Pydantic schemas rejecting injected `role`/`owner_id`/`is_active` (`422` + `API3` event) |
| `API4` | Unrestricted Resource Consumption | Request-burst detection, oversized payload checks, sliding-window HTTP `429` rate limiting |
| `API5` | BFLA | `require_roles(...)` guards across admin/analyst endpoints (`403` + `API5` event) |
| `API6` | Sensitive Business Flow Abuse | Per-IP rate monitoring on sensitive flows (`/auth/register`, `/api/security-checks/sensitive-flow`) |
| `API7` | SSRF | Static offline URL validator blocking loopback, RFC1918, link-local/metadata, obfuscated IPs & non-HTTP(S) schemes |
| `API8` | Security Misconfiguration | `SecurityHeadersMiddleware`, dangerous method & config probe detection (`/.env`, `/.git`), live `/api/security-checks/config-audit` |
| `API9` | Improper API Inventory | Startup route sync (`_IncludedRouter` aware), dynamic path normalization (`/{id}`, `/{uuid}`), `404`/`405` shadow tracking |
| `API10` | Unsafe Consumption of APIs | Simulated upstream JSON schema allowlist, size limit, and XSS/SQLi/path-traversal taint checks |

## 5. AI Anomaly Detection Methodology (Isolation Forest)
- **Features (7):** `requests_per_minute`, `failed_auth_attempts`, `request_size_bytes`, `response_time_ms`, `error_rate`, `endpoint_access_frequency`, `unique_endpoints_ratio`.
- **Pipeline:** Dataset preparation (`800` normal train, `200` normal + `120` multi-attack validation split covering burst/DoS, credential stuffing, oversized exfiltration, and shadow scanning) → z-score standardization → Isolation Forest (`n_estimators=160`, `contamination=0.05`) → evaluation → `joblib` artifact persistence (`backend/ml_artifacts/`).
- **Engine Transparency:** Tries `scikit-learn` first. Where Windows Application Control blocks unsigned `scikit-learn` `.pyd` binaries, automatically runs a verified `numpy` Isolation Forest (Liu, Ting & Zhou 2008) and reports `"backend_engine"` in every response.
- **Validation Metrics (Recorded Run):** Precision `0.9677` | Recall `1.0000` | F1 `0.9836` | Accuracy `0.9875` | ROC-AUC `1.0000` (`TP=120, FP=4, TN=196, FN=0`).
- **Design Principle:** Machine learning flags statistical anomalies and complements—never replaces—deterministic OWASP rules and authorization checks.

## 6. Windows Application Control Notes
- `DISABLE_SQLALCHEMY_CEXT=1` is set automatically in `app/__init__.py` so SQLAlchemy runs cleanly in pure Python.
- `pg8000` is the default PostgreSQL driver (`postgresql+pg8000://...`), avoiding blocked `psycopg_binary` DLLs.

## 7. Security & Ethics Statement
- All attack/probe scenarios (`API1`, `API3`, `API6`, `API7`, `API8`, `API10`) are strictly **safe, controlled, local simulations**.
- The SSRF validator performs static checks only and never initiates outbound connections.
- Admin lockout guards prevent accidental self-demotion, self-deactivation, self-IP blocking, and permanent admin credential lockout.
