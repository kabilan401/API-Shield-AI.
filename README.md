# APIShield AI

**AI-Powered API Abuse Detection and Prevention System**

## Development Status
- **Phase 1 (Complete):** FastAPI foundation (`/`, `/health`, safe CORS, structured audit logging, global safe error handlers).
- **Phase 2 (Complete):**
  - SQLAlchemy 2.x ORM models & Alembic migration for `apishield_db`:
    - `users`, `protected_resources`, `api_endpoints`, `api_requests`, `detection_rules`, `security_events`, `incidents`, `blocked_ips`, `model_predictions`
  - Bcrypt password hashing (`rounds=12`), strict JWT auth (`PyJWT`), RBAC/BFLA prevention, BOLA protection (`/api/resources/{id}`), failed login detection & admin lockout guard.
- **Phase 3 (Complete):**
  - Pure ASGI `TrafficMonitoringMiddleware` recording source IP, HTTP method, path, endpoint ID, user ID, status code, response time (ms), request size (bytes), and user agent into `api_requests` (never logs passwords, tokens, or bodies).
  - Automatic FastAPI route discovery & security metadata sync into `api_endpoints` on startup (`lifespan`) and via `POST /api/inventory/sync`.
  - Undocumented endpoint detection (`404`) and disallowed method detection (`405`) with path segment normalization (`/{id}`, `/{uuid}`, `/{token}`) and `API9` `SecurityEvent` logging.
  - Filterable traffic logs, real-time traffic summaries, and endpoint inventory analytics REST APIs.
- **Phase 4 (Complete):**
  - Idempotent startup seeding of all 10 OWASP API Security Top 10 rules (`API1`–`API10`) in PostgreSQL `detection_rules`.
  - Inline detection engine (`services/detection.py`), static SSRF URL validator (`services/url_validator.py`), unsafe upstream payload validator (`API10`), live configuration auditor (`API8`), `SecurityHeadersMiddleware`, and `API3` BOPLA extra-field injection detection.
  - Endpoints: `GET /api/threats`, `GET /api/threats/summary`, `GET /api/threats/rules`, `PATCH /api/threats/rules/{rule_code}`, and controlled local checks under `/api/security-checks/*`.
- **Phase 5 (Complete):**
  - Behavioral traffic feature extractor (7 features: `requests_per_minute`, `failed_auth_attempts`, `request_size_bytes`, `response_time_ms`, `error_rate`, `endpoint_access_frequency`, `unique_endpoints_ratio`).
  - Isolation Forest training, evaluation (precision, recall, F1, accuracy, ROC-AUC, confusion matrix), artifact persistence (`backend/ml_artifacts/`), and z-score deviation explanations.
  - Uses `scikit-learn` automatically where permitted, with a transparent verified `numpy` Isolation Forest (Liu et al. 2008) fallback when Windows Application Control blocks unsigned `sklearn._dist_metrics.pyd`.
  - Endpoints: `POST /api/ai/analyze`, `GET /api/ai/model-status`, `POST /api/ai/train` (admin), `GET /api/ai/predictions`.
- **Phase 6 (Complete):**
  - Composite 0–100 Risk Analysis Engine (`low`/`medium`/`high`/`critical`) combining rule severity, auth failures, request behavior, and ML anomaly scores with factor-by-factor explanations.
  - Automated Prevention Middleware (`PreventionMiddleware`): active temporary IP blocks (`403`), configurable sliding-window rate limits (`429`), auto-block/admin-lockout protection (`protected_ips`), and admin unblock.
  - Incident Management (`incidents` table with `INC-YYYYMMDD-XXXXXX` UIDs, deduplication, auto-generation, investigation & resolution workflow).
  - Consolidated Security Analytics Report (`GET /api/reports/summary`).
- **Phase 7 (Complete):**
  - React 18 + Vite + Tailwind CSS + Recharts dark SOC-style dashboard in `frontend/`.
  - All 10 live backend-connected sections: Overview, Live API Traffic, Threat Detection (with safe API7 SSRF & API10 upstream validators), AI Anomaly Analysis, Risk Assessment, API Inventory, Blocked IP Addresses, Incident Management, Security Reports (JSON export), and Settings (prevention policy + API8 config audit).
  - Real JWT authentication (`sessionStorage`), role-gated SOC views, auto-refresh toggle, time-window selector, live backend health badge, and responsive sidebar/tables.
- **Phase 8 (Complete):**
  - Full integration test verification (`29/29` pytest + live Vite-proxy → FastAPI → PostgreSQL end-to-end probe + production `vite build`).
  - Importable Postman collection: [docs/APIShield_AI.postman_collection.json](docs/APIShield_AI.postman_collection.json)
  - Complete technical documentation: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
  - IISF presentation outline, 5-minute demo script & viva Q&A: [docs/IISF_PRESENTATION.md](docs/IISF_PRESENTATION.md)
  - One-click Windows launcher: [start_apishield.ps1](start_apishield.ps1)

## Documentation & Demo Resources
- **Architecture & OWASP/ML Docs:** `docs/ARCHITECTURE.md`
- **IISF Presentation & Demo Script:** `docs/IISF_PRESENTATION.md`
- **Postman Collection:** `docs/APIShield_AI.postman_collection.json`
- **One-Click Start (Windows):** `.\start_apishield.ps1`
- **Populate Live Demo Telemetry:** `cd backend; ..\.venv\Scripts\python.exe scripts\simulate_demo_traffic.py`
- **Docker Compose Deployment:** `docker compose up --build` (runs PostgreSQL 17, FastAPI with native `scikit-learn`, and Nginx-served React dashboard on `http://localhost:5173`)

## Phase 2 Quick Start (Windows PowerShell)

> **Note:** GitHub Pages only renders static files (such as this `README.md`) and cannot run the FastAPI backend or PostgreSQL database. To view the live React SOC dashboard locally, run `.\start_apishield.ps1` and open `http://localhost:5173`. To host publicly, deploy `backend/` + PostgreSQL on a container host (Render/Railway) and `frontend/` on Vercel/Netlify with `VITE_API_BASE_URL` set to your backend URL.

### 1. Install PostgreSQL (if not yet installed)
```powershell
winget install PostgreSQL.PostgreSQL.17
```
Or download from https://www.postgresql.org/download/windows/.

### 2. Create `apishield_db`
```powershell
psql -U postgres -f backend/scripts/init_db.sql
```
> **Note (Windows Application Control):** The project defaults to the pure-Python `pg8000` PostgreSQL driver (`postgresql+pg8000://...`) and sets `DISABLE_SQLALCHEMY_CEXT=1` so Windows Application Control policies cannot block unsigned `.pyd` extensions inside `.venv`.

### 3. Configure Environment
```powershell
Copy-Item backend\.env.example backend\.env
# Update DATABASE_URL password and generate a SECRET_KEY:
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 4. Run Migrations
```powershell
cd backend
..\.venv\Scripts\alembic.exe upgrade head
```

### 5. (Optional) Seed Demo Admin & Analyst Accounts
Set `SEED_ADMIN_PASSWORD` and `SEED_USER_PASSWORD` in `backend/.env`, then:
```powershell
..\.venv\Scripts\python.exe scripts\seed_users.py
```

### 6. Start the FastAPI Server
```powershell
..\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```
Open Swagger UI at `http://127.0.0.1:8000/docs`.

### 7. Run Automated Phase 2 Tests
```powershell
..\.venv\Scripts\pytest.exe -v
```

## API Endpoints (Phases 1–6)

| Method | Path | Access | Purpose |
|---|---|---|---|
| `GET` | `/` | Public | Service metadata (Phase 1) |
| `GET` | `/health` | Public | Live API & DB health check (Phase 1) |
| `POST` | `/auth/register` | Public | Register standard user (`role="user"` enforced) |
| `POST` | `/auth/login` | Public | Login & issue signed JWT |
| `GET` | `/auth/me` | Authenticated | Current user profile |
| `GET` | `/auth/users` | Admin only | List users (RBAC / BFLA check) |
| `PATCH` | `/auth/users/{user_id}/role` | Admin only | Update role (prevents self-demotion) |
| `PATCH` | `/auth/users/{user_id}/status` | Admin only | Activate/deactivate (prevents self-lockout) |
| `GET` | `/auth/security-events` | Admin / Analyst | View recorded API1/API2/API5 events |
| `POST` | `/api/resources` | Authenticated | Create user-owned resource |
| `GET` | `/api/resources` | Authenticated | List own resources (`?scope=all` admin only) |
| `GET` | `/api/resources/{id}` | Owner / Admin | Read resource (BOLA protected) |
| `PATCH` | `/api/resources/{id}` | Owner / Admin | Update resource (BOLA protected) |
| `DELETE` | `/api/resources/{id}` | Owner / Admin | Delete resource (BOLA protected) |
| `GET` | `/api/traffic` | Admin / Analyst | Filterable, paginated HTTP traffic logs (Phase 3) |
| `GET` | `/api/traffic/summary` | Admin / Analyst | Real-time traffic stats, breakdowns & timeline (Phase 3) |
| `GET` | `/api/inventory` | Admin / Analyst | Discovered documented & undocumented endpoints (Phase 3) |
| `GET` | `/api/inventory/{endpoint_id}` | Admin / Analyst | Endpoint telemetry & recent requests (Phase 3) |
| `POST` | `/api/inventory/sync` | Admin only | Re-sync FastAPI routes into inventory (Phase 3) |
| `PATCH` | `/api/inventory/{endpoint_id}` | Admin only | Update endpoint documentation/role metadata (Phase 3) |
| `GET` | `/api/threats` | Admin / Analyst | Filterable, paginated detected threat events (Phase 4) |
| `GET` | `/api/threats/summary` | Admin / Analyst | Threat counts by rule, severity, IP, endpoint & timeline (Phase 4) |
| `GET` | `/api/threats/rules` | Admin / Analyst | List all 10 OWASP API detection rules (Phase 4) |
| `PATCH` | `/api/threats/rules/{rule_code}` | Admin only | Enable/disable or tune rule thresholds (Phase 4) |
| `POST` | `/api/security-checks/validate-url` | Authenticated | Offline SSRF URL validator (`API7`, no outbound calls) |
| `POST` | `/api/security-checks/validate-upstream` | Authenticated | Simulated upstream JSON safety check (`API10`) |
| `GET` | `/api/security-checks/config-audit` | Admin only | Live runtime configuration audit (`API8`) |
| `POST` | `/api/security-checks/sensitive-flow` | Authenticated | Controlled business-flow endpoint (`API6`) |
| `POST` | `/api/ai/analyze` | Admin / Analyst | Score live IP traffic or feature snapshot with Isolation Forest (Phase 5) |
| `GET` | `/api/ai/model-status` | Admin / Analyst | Model metadata, engine, baseline stats & evaluation metrics (Phase 5) |
| `POST` | `/api/ai/train` | Admin only | Train/retrain and evaluate Isolation Forest (Phase 5) |
| `GET` | `/api/ai/predictions` | Admin / Analyst | Paginated anomaly prediction history (Phase 5) |
| `GET` | `/api/risk/summary` | Admin / Analyst | Risk distribution & top risky source IPs (Phase 6) |
| `GET` | `/api/risk/assess` | Admin / Analyst | Factor-by-factor 0–100 risk explanation for one IP (Phase 6) |
| `GET` | `/api/blocked-ips` | Admin / Analyst | List blocked IPs & active status (Phase 6) |
| `POST` | `/api/blocked-ips` | Admin only | Manually block IP (guards caller self-block) (Phase 6) |
| `DELETE` | `/api/blocked-ips/{ip}` | Admin only | Unblock IP address (Phase 6) |
| `GET` / `PATCH` | `/api/prevention/settings` | Admin only | View/update rate-limit & auto-block thresholds (Phase 6) |
| `GET` | `/api/incidents` | Admin / Analyst | Filterable incidents with status counts (Phase 6) |
| `GET` / `PATCH` | `/api/incidents/{incident_id}` | Admin / Analyst | Inspect or resolve incident by ID or `INC-...` UID (Phase 6) |
| `GET` | `/api/reports/summary` | Admin / Analyst | Consolidated executive & SOC security report (Phase 6) |
