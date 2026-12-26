# APIShield AI — IISF Presentation Deck & Live Demo Script

## Slide-by-Slide Outline (12 Slides)

### Slide 1: Title
- **APIShield AI** — *AI-Powered API Abuse Detection & Prevention System*
- Tagline: Combining deterministic OWASP API Security Top 10 defense with explainable Isolation Forest anomaly detection.
- Tech Stack: FastAPI · PostgreSQL (`apishield_db`) · Isolation Forest · React.js · Tailwind CSS · Recharts

### Slide 2: Problem Statement
- Modern web/mobile platforms depend on REST APIs exposing sensitive data and business logic.
- Traditional firewalls miss **logical abuse** (BOLA, BFLA, BOPLA), **shadow endpoints**, and **behavioral anomalies** (credential stuffing, rapid scraping).

### Slide 3: Objectives
- Monitor API traffic and discover undocumented endpoints in real time.
- Detect all **10 OWASP API Security Top 10** threat categories.
- Score source IP risk (`0–100`) with clear explanations.
- Automatically prevent abuse (rate limits, temporary IP blocks, incident generation) without locking out admins.
- Present real-time PostgreSQL telemetry in a dark SOC dashboard.

### Slide 4: System Architecture
- Include Mermaid diagram from `docs/ARCHITECTURE.md`.
- Highlight middleware chain: `CORS → SecurityHeaders → Prevention → TrafficMonitor → FastAPI → PostgreSQL`.

### Slide 5: Authentication, RBAC & BOLA Prevention
- Bcrypt (`rounds=12`) password hashing + timing-attack dummy verification.
- Strict JWT validation (`sub`, `role`, `type`, `jti`, `iat`, `exp`).
- `extra="forbid"` schemas blocking role/owner injection (`API3`).
- Resource ownership enforcement (`API1`) + admin self-lockout guards.

### Slide 6: Real-Time Traffic Monitoring & API Inventory
- Pure ASGI middleware logging metadata only (zero secrets/bodies stored).
- Automatic FastAPI route discovery + dynamic normalization (`/{id}`, `/{uuid}`, `/{token}`).
- Detects shadow endpoints (`404`) and disallowed methods (`405`) as `API9`.

### Slide 7: OWASP API Top 10 Rule Engine
- Show the 10-rule table (`API1`–`API10`) seeded in PostgreSQL `detection_rules`.
- Admin runtime toggle & threshold tuning.
- Offline SSRF validator (`API7`), simulated upstream taint validator (`API10`), and live config audit (`API8`).

### Slide 8: AI Anomaly Detection (Isolation Forest)
- 7 behavioral features extracted from live traffic.
- Real metrics: **Precision 96.8% · Recall 100% · F1 98.4% · Accuracy 98.8% · ROC-AUC 1.000**.
- Honest engineering note: **AI complements rules** — it detects abnormal traffic patterns while deterministic checks enforce authorization and injection safety.

### Slide 9: Explainable Risk Scoring (0–100) & Automated Prevention
- Bands: `0–29` Low · `30–59` Medium · `60–79` High · `80–100` Critical.
- Factor breakdown: rule severity (`+45`), auth failures (`+20`), request behavior (`+15`), ML anomaly (`+20`).
- Automated prevention: HTTP `429` rate limit, HTTP `403` temporary IP block, deduplicated `INC-...` incidents, protected admin IPs.

### Slide 10: Live SOC Dashboard Walkthrough
- Screenshot/demo of the 10 React sections: Overview, Live API Traffic, Threat Detection, AI Anomaly Analysis, Risk Assessment, API Inventory, Blocked IPs, Incident Management, Security Reports, Settings.

### Slide 11: Testing & Verification Summary
- **29/29 automated `pytest` tests passing** across Phases 2–6.
- Live PostgreSQL `apishield_db` verified (`9` tables via Alembic).
- React production bundle built cleanly (`vite build`, `0` errors).
- Postman collection (`docs/APIShield_AI.postman_collection.json`) ready for interactive QA.

### Slide 12: Future Enhancements & Conclusion
- Multi-tenant API gateway proxy for monitoring external microservices.
- Webhook/email/SIEM alert integrations (Slack, Microsoft Teams, Splunk).
- Redis-backed distributed rate limiting for horizontal scaling.
- Real-world labeled traffic retraining pipeline + drift monitoring.

---

## 5-Minute Live Demo Script (IISF Judges)
1. **Start Platform:** Run `.\start_apishield.ps1` (or show running `http://localhost:5173` and `http://127.0.0.1:8000/docs`).
2. **Sign In:** Log in at `http://localhost:5173` as `admin@apishield.example.com`.
3. **Overview:** Show live database health (`healthy / db:connected`), endpoint count (`43` documented), and zero hardcoded data.
4. **Trigger Shadow Endpoint (`API9`):** Open `http://127.0.0.1:8000/api/hidden-demo-probe` (`404`), refresh **API Inventory** → show it appears under *Shadow / Undocumented*.
5. **Trigger SSRF (`API7`) & Upstream (`API10`):** In **Threat Detection**, click **Validate URL** with `http://169.254.169.254/latest/meta-data/` → blocked (`90/100`), then **Check Payload** → rejected (`API10`).
6. **Run AI Anomaly Analysis:** In **AI Anomaly Analysis**, toggle *Manual 7-feature snapshot* → click **Analyze Traffic** → show `ANOMALY DETECTED` with z-score explanation.
7. **Inspect Risk & Incident:** Open **Risk Assessment** (assess `127.0.0.1`) and **Incident Management** → resolve the auto-created `INC-...` incident with notes.
8. **Export Report:** Open **Security Reports** → click **Export JSON** to show live executive reporting.

## Anticipated Viva Questions & Concise Answers
- **Why combine Isolation Forest with rules instead of AI alone?**  
  Rules give exact, explainable enforcement for deterministic flaws (like BOLA or SSRF), while Isolation Forest catches unknown behavioral anomalies (bursts, scanning, unusual payload/error distributions) without requiring labeled attack logs.
- **Why not block `127.0.0.1` automatically during the demo?**  
  `protected_ips` prevents accidental administrator lockout while still generating security events and incidents; external/test IPs like `203.0.113.55` are blocked automatically or manually with `403`.
- **Are passwords or JWT tokens stored in traffic logs?**  
  No. Passwords are hashed with bcrypt (`rounds=12`), and `TrafficMonitoringMiddleware` records metadata only—never Authorization headers, cookies, or request bodies.
- **Why does `/api/ai/model-status` mention `numpy-isolation-forest`?**  
  On this Windows host, Windows Application Control blocks unsigned `scikit-learn` `.pyd` DLLs. The backend tries `scikit-learn` first and transparently uses an exact `numpy` implementation of Liu, Ting & Zhou (2008) Isolation Forest, reporting the active engine honestly.
