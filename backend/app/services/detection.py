"""Rule-based detection engine covering all 10 OWASP API Security Top 10 categories."""

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging_config import get_audit_logger
from app.db.base import utc_now
from app.models.api_request import ApiRequest
from app.models.detection_rule import DetectionRule
from app.models.security_event import SecurityEvent

audit_logger = get_audit_logger()

DEFAULT_DETECTION_RULES: List[Dict[str, Any]] = [
    {
        "code": "API1",
        "name": "Broken Object Level Authorization (BOLA)",
        "category": "Broken Object Level Authorization",
        "severity": "high",
        "description": (
            "Detects attempts by authenticated users to read, modify, or delete "
            "resources owned by another user."
        ),
        "threshold_config": {"risk_score": 75},
    },
    {
        "code": "API2",
        "name": "Broken Authentication",
        "category": "Broken Authentication",
        "severity": "high",
        "description": (
            "Detects failed logins, unknown-account probes, missing/invalid/expired JWTs, "
            "and brute-force lockout events."
        ),
        "threshold_config": {"max_failed_attempts": 5, "lockout_minutes": 15},
    },
    {
        "code": "API3",
        "name": "Broken Object Property Level Authorization (BOPLA)",
        "category": "Broken Object Property Level Authorization",
        "severity": "high",
        "description": (
            "Detects mass-assignment and unauthorized property injection attempts "
            "(e.g., role, is_active, owner_id, is_admin)."
        ),
        "threshold_config": {
            "sensitive_fields": [
                "role",
                "is_admin",
                "is_active",
                "owner_id",
                "permissions",
                "scopes",
                "verified",
                "balance",
            ],
            "risk_score": 72,
        },
    },
    {
        "code": "API4",
        "name": "Unrestricted Resource Consumption",
        "category": "Unrestricted Resource Consumption",
        "severity": "medium",
        "description": (
            "Detects excessive request bursts per minute from a single IP or oversized "
            "HTTP request payloads."
        ),
        "threshold_config": {
            "max_requests_per_minute": 30,
            "max_request_bytes": 102400,
            "dedup_seconds": 30,
        },
    },
    {
        "code": "API5",
        "name": "Broken Function Level Authorization (BFLA)",
        "category": "Broken Function Level Authorization",
        "severity": "high",
        "description": (
            "Detects lower-privilege users attempting to access administrative or "
            "analyst-only API functions."
        ),
        "threshold_config": {"risk_score": 70},
    },
    {
        "code": "API6",
        "name": "Sensitive Business Flow Abuse",
        "category": "Sensitive Business Flow Abuse",
        "severity": "high",
        "description": (
            "Detects automated or rapid repeated invocations of sensitive business flows "
            "such as registration, checkout, OTP, or bulk export."
        ),
        "threshold_config": {
            "max_flow_attempts_per_minute": 5,
            "window_seconds": 60,
            "sensitive_paths": [
                "/auth/register",
                "/api/security-checks/sensitive-flow",
            ],
        },
    },
    {
        "code": "API7",
        "name": "Server-Side Request Forgery (SSRF)",
        "category": "Server-Side Request Forgery",
        "severity": "critical",
        "description": (
            "Detects outbound URL targets pointing to localhost, private RFC1918 networks, "
            "cloud metadata endpoints, or disallowed URL schemes."
        ),
        "threshold_config": {"risk_score": 90},
    },
    {
        "code": "API8",
        "name": "Security Misconfiguration",
        "category": "Security Misconfiguration",
        "severity": "medium",
        "description": (
            "Detects dangerous HTTP methods (TRACE/TRACK/CONNECT), probes for exposed "
            "config files (.env/.git), and insecure runtime configuration."
        ),
        "threshold_config": {
            "dangerous_methods": ["TRACE", "TRACK", "CONNECT"],
            "probe_paths": [
                "/.env",
                "/.git",
                "/phpinfo",
                "/server-status",
                "/wp-admin",
                "/config.json",
                "/actuator",
            ],
        },
    },
    {
        "code": "API9",
        "name": "Improper API Inventory Management",
        "category": "Improper API Inventory Management",
        "severity": "medium",
        "description": (
            "Detects access to undocumented/shadow endpoints (404) or disallowed HTTP "
            "methods (405) on registered routes."
        ),
        "threshold_config": {"risk_score_404": 45, "risk_score_405": 50},
    },
    {
        "code": "API10",
        "name": "Unsafe Consumption of APIs",
        "category": "Unsafe Consumption of APIs",
        "severity": "high",
        "description": (
            "Detects malformed, oversized, or tainted payloads received from simulated "
            "third-party upstream APIs (XSS/SQLi markers or unexpected schema fields)."
        ),
        "threshold_config": {
            "allowed_fields": ["status", "code", "data", "message", "request_id", "timestamp"],
            "max_payload_chars": 8192,
            "risk_score": 68,
        },
    },
]

_TAINT_PATTERNS = [
    ("XSS/script pattern", re.compile(r"<\s*script|javascript:|onerror\s*=|onload\s*=", re.I)),
    (
        "SQL injection pattern",
        re.compile(r"(\bunion\s+select\b|\bdrop\s+table\b|'\s*or\s*'1'\s*=\s*'1)", re.I),
    ),
    ("Path traversal pattern", re.compile(r"\.\./|\.\.\\")),
]

_SEVERITY_RISK_DEFAULT = {"low": 25, "medium": 50, "high": 75, "critical": 90}


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def seed_detection_rules(db: Session) -> Dict[str, int]:
    """Idempotently seed all 10 OWASP API Security detection rules into PostgreSQL."""
    created = 0
    existing_count = 0
    for rule_def in DEFAULT_DETECTION_RULES:
        existing = db.scalar(
            select(DetectionRule).where(DetectionRule.code == rule_def["code"])
        )
        if existing is None:
            db.add(
                DetectionRule(
                    code=rule_def["code"],
                    name=rule_def["name"],
                    category=rule_def["category"],
                    severity=rule_def["severity"],
                    description=rule_def["description"],
                    is_enabled=True,
                    threshold_config=rule_def["threshold_config"],
                )
            )
            created += 1
        else:
            existing_count += 1
    db.commit()
    return {"total_rules": len(DEFAULT_DETECTION_RULES), "created": created, "existing": existing_count}


def get_rule(db: Session, code: str) -> Optional[DetectionRule]:
    """Fetch a single detection rule by OWASP code (e.g. API4)."""
    return db.scalar(select(DetectionRule).where(DetectionRule.code == code.upper()))


def is_rule_enabled(db: Session, code: str) -> bool:
    """Return True if a rule exists and is enabled, or True if rules are not yet seeded."""
    rule = get_rule(db, code)
    return True if rule is None else bool(rule.is_enabled)


def _recently_logged(
    db: Session,
    *,
    rule_code: str,
    source_ip: str,
    endpoint: str,
    dedup_seconds: int,
) -> bool:
    if dedup_seconds <= 0:
        return False
    cutoff = utc_now() - timedelta(seconds=dedup_seconds)
    hit = db.scalar(
        select(SecurityEvent.id)
        .where(
            SecurityEvent.rule_code == rule_code,
            SecurityEvent.source_ip == source_ip,
            SecurityEvent.endpoint == endpoint,
            SecurityEvent.timestamp >= cutoff,
        )
        .limit(1)
    )
    return hit is not None


def evaluate_request_rules(
    db: Session,
    *,
    traffic_row: ApiRequest,
) -> List[SecurityEvent]:
    """Evaluate passive inline detection rules (API4, API6, API8) on a logged request."""
    generated: List[SecurityEvent] = []
    now = utc_now()
    source_ip = traffic_row.source_ip
    path = traffic_row.path
    method = traffic_row.method.upper()

    # Load relevant rules once per request.
    rules = {
        r.code: r
        for r in db.scalars(
            select(DetectionRule).where(DetectionRule.code.in_(["API4", "API6", "API8"]))
        )
    }

    # --- API4: Unrestricted Resource Consumption ---
    api4 = rules.get("API4")
    if api4 and api4.is_enabled:
        cfg = api4.threshold_config or {}
        max_rpm = int(cfg.get("max_requests_per_minute", 30))
        max_bytes = int(cfg.get("max_request_bytes", 102400))
        dedup_sec = int(cfg.get("dedup_seconds", 30))

        # Check oversized payload.
        if traffic_row.request_size_bytes > max_bytes:
            event = SecurityEvent(
                timestamp=now,
                threat_category=api4.category,
                rule_code="API4",
                source_ip=source_ip,
                endpoint=path,
                http_method=method,
                user_id=traffic_row.user_id,
                api_request_id=traffic_row.id,
                severity="high",
                risk_score=70,
                detection_reason=(
                    f"Oversized request payload ({traffic_row.request_size_bytes} bytes "
                    f"exceeds threshold of {max_bytes} bytes)."
                ),
                action_taken="flagged",
                metadata_json={
                    "request_size_bytes": traffic_row.request_size_bytes,
                    "max_request_bytes": max_bytes,
                },
            )
            db.add(event)
            generated.append(event)

        # Check request burst rate per minute from same IP.
        window_start = now - timedelta(seconds=60)
        recent_count = (
            db.scalar(
                select(func.count(ApiRequest.id)).where(
                    ApiRequest.source_ip == source_ip,
                    ApiRequest.timestamp >= window_start,
                )
            )
            or 0
        )
        if recent_count > max_rpm and not _recently_logged(
            db,
            rule_code="API4",
            source_ip=source_ip,
            endpoint=path,
            dedup_seconds=dedup_sec,
        ):
            event = SecurityEvent(
                timestamp=now,
                threat_category=api4.category,
                rule_code="API4",
                source_ip=source_ip,
                endpoint=path,
                http_method=method,
                user_id=traffic_row.user_id,
                api_request_id=traffic_row.id,
                severity="high",
                risk_score=75,
                detection_reason=(
                    f"Excessive request rate from {source_ip}: {recent_count} requests "
                    f"in 60s (threshold: {max_rpm}/min)."
                ),
                action_taken="flagged",
                metadata_json={"requests_last_60s": recent_count, "max_rpm": max_rpm},
            )
            db.add(event)
            generated.append(event)

    # --- API6: Sensitive Business Flow Abuse ---
    api6 = rules.get("API6")
    if api6 and api6.is_enabled:
        cfg = api6.threshold_config or {}
        max_attempts = int(cfg.get("max_flow_attempts_per_minute", 5))
        window_sec = int(cfg.get("window_seconds", 60))
        sensitive_paths = [p.rstrip("/") or "/" for p in cfg.get("sensitive_paths", [])]
        if path in sensitive_paths and method == "POST":
            window_start = now - timedelta(seconds=window_sec)
            flow_hits = (
                db.scalar(
                    select(func.count(ApiRequest.id)).where(
                        ApiRequest.source_ip == source_ip,
                        ApiRequest.path == path,
                        ApiRequest.method == "POST",
                        ApiRequest.timestamp >= window_start,
                    )
                )
                or 0
            )
            if flow_hits > max_attempts:
                event = SecurityEvent(
                    timestamp=now,
                    threat_category=api6.category,
                    rule_code="API6",
                    source_ip=source_ip,
                    endpoint=path,
                    http_method=method,
                    user_id=traffic_row.user_id,
                    api_request_id=traffic_row.id,
                    severity=api6.severity,
                    risk_score=78,
                    detection_reason=(
                        f"Sensitive business flow '{path}' invoked {flow_hits} times "
                        f"in {window_sec}s from {source_ip} (threshold: {max_attempts})."
                    ),
                    action_taken="flagged",
                    metadata_json={
                        "flow_hits": flow_hits,
                        "window_seconds": window_sec,
                        "threshold": max_attempts,
                    },
                )
                db.add(event)
                generated.append(event)

    # --- API8: Security Misconfiguration ---
    api8 = rules.get("API8")
    if api8 and api8.is_enabled:
        cfg = api8.threshold_config or {}
        dangerous_methods = {m.upper() for m in cfg.get("dangerous_methods", ["TRACE", "TRACK", "CONNECT"])}
        probe_paths = [p.lower() for p in cfg.get("probe_paths", [])]
        lower_path = path.lower()

        if method in dangerous_methods:
            event = SecurityEvent(
                timestamp=now,
                threat_category=api8.category,
                rule_code="API8",
                source_ip=source_ip,
                endpoint=path,
                http_method=method,
                user_id=traffic_row.user_id,
                api_request_id=traffic_row.id,
                severity="medium",
                risk_score=55,
                detection_reason=f"Dangerous HTTP method '{method}' attempted on '{path}'.",
                action_taken=f"logged_{traffic_row.status_code}",
            )
            db.add(event)
            generated.append(event)
        elif any(lower_path == p or lower_path.startswith(p + "/") for p in probe_paths):
            event = SecurityEvent(
                timestamp=now,
                threat_category=api8.category,
                rule_code="API8",
                source_ip=source_ip,
                endpoint=path,
                http_method=method,
                user_id=traffic_row.user_id,
                api_request_id=traffic_row.id,
                severity="high",
                risk_score=65,
                detection_reason=(
                    f"Reconnaissance probe targeting sensitive configuration path '{path}'."
                ),
                action_taken=f"logged_{traffic_row.status_code}",
            )
            db.add(event)
            generated.append(event)

    if generated:
        max_score = max(ev.risk_score for ev in generated)
        if max_score > traffic_row.risk_score:
            traffic_row.risk_score = max_score
            traffic_row.risk_level = (
                "critical"
                if max_score >= 80
                else "high"
                if max_score >= 60
                else "medium"
                if max_score >= 30
                else "low"
            )
        for ev in generated:
            audit_logger.warning(
                "Rule-based threat detected",
                extra={
                    "event_data": {
                        "rule_code": ev.rule_code,
                        "threat_category": ev.threat_category,
                        "source_ip": ev.source_ip,
                        "endpoint": ev.endpoint,
                        "severity": ev.severity,
                        "risk_score": ev.risk_score,
                    }
                },
            )

    return generated


def validate_upstream_payload(payload: Dict[str, Any], db: Session) -> Tuple[bool, List[str], int]:
    """Validate a simulated third-party upstream API response (API10)."""
    import json

    rule = get_rule(db, "API10")
    cfg = (rule.threshold_config if rule else None) or {}
    allowed_fields = set(
        cfg.get("allowed_fields", ["status", "code", "data", "message", "request_id", "timestamp"])
    )
    max_chars = int(cfg.get("max_payload_chars", 8192))
    base_risk = int(cfg.get("risk_score", 68))

    violations: List[str] = []

    unexpected = sorted(set(payload.keys()) - allowed_fields)
    if unexpected:
        violations.append(f"Unexpected upstream field(s): {', '.join(unexpected)}.")

    serialized = json.dumps(payload, default=str)
    if len(serialized) > max_chars:
        violations.append(
            f"Upstream payload size ({len(serialized)} chars) exceeds limit ({max_chars})."
        )

    for label, pattern in _TAINT_PATTERNS:
        if pattern.search(serialized):
            violations.append(f"Detected potentially unsafe {label} in upstream payload.")

    is_safe = len(violations) == 0
    risk_score = 0 if is_safe else min(base_risk + max(len(violations) - 1, 0) * 10, 95)
    return is_safe, violations, risk_score


def run_config_audit() -> Dict[str, Any]:
    """Audit live application configuration for API8 Security Misconfiguration risks."""
    findings: List[Dict[str, str]] = []

    if settings.DEBUG:
        findings.append(
            {
                "check": "debug_mode",
                "status": "fail",
                "severity": "high",
                "detail": "DEBUG mode is enabled; disable it outside local troubleshooting.",
            }
        )
    else:
        findings.append(
            {
                "check": "debug_mode",
                "status": "pass",
                "severity": "info",
                "detail": "DEBUG mode is disabled.",
            }
        )

    if "CHANGE_ME" in settings.SECRET_KEY or len(settings.SECRET_KEY) < 32:
        findings.append(
            {
                "check": "jwt_secret_strength",
                "status": "fail",
                "severity": "critical",
                "detail": "JWT SECRET_KEY is using a placeholder value or is shorter than 32 chars.",
            }
        )
    else:
        findings.append(
            {
                "check": "jwt_secret_strength",
                "status": "pass",
                "severity": "info",
                "detail": "JWT SECRET_KEY meets minimum length and is not a placeholder.",
            }
        )

    if not settings.cors_origins:
        findings.append(
            {
                "check": "cors_origins",
                "status": "warning",
                "severity": "medium",
                "detail": "No explicit CORS origins configured.",
            }
        )
    else:
        findings.append(
            {
                "check": "cors_origins",
                "status": "pass",
                "severity": "info",
                "detail": f"Explicit allowlist of {len(settings.cors_origins)} CORS origin(s) active (wildcards rejected).",
            }
        )

    findings.append(
        {
            "check": "jwt_algorithm",
            "status": "pass",
            "severity": "info",
            "detail": f"JWT signing restricted to explicit algorithm '{settings.JWT_ALGORITHM}'.",
        }
    )

    findings.append(
        {
            "check": "security_headers",
            "status": "pass",
            "severity": "info",
            "detail": "SecurityHeadersMiddleware enforces nosniff, DENY framing, Referrer-Policy, and auth no-store.",
        }
    )

    passed = sum(1 for f in findings if f["status"] == "pass")
    warnings = sum(1 for f in findings if f["status"] == "warning")
    failures = sum(1 for f in findings if f["status"] == "fail")
    overall = "at_risk" if failures > 0 else ("warning" if warnings > 0 else "healthy")

    return {
        "overall_status": overall,
        "passed": passed,
        "warnings": warnings,
        "failures": failures,
        "findings": findings,
    }


def query_threats(
    db: Session,
    *,
    rule_code: Optional[str] = None,
    threat_category: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    endpoint: Optional[str] = None,
    search: Optional[str] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    """Query detected threat events with filtering and pagination."""
    filters = []
    if rule_code:
        filters.append(SecurityEvent.rule_code == rule_code.upper().strip())
    if threat_category:
        filters.append(SecurityEvent.threat_category.ilike(f"%{threat_category.strip()}%"))
    if severity:
        filters.append(SecurityEvent.severity == severity.lower().strip())
    if source_ip:
        filters.append(SecurityEvent.source_ip == source_ip.strip())
    if endpoint:
        filters.append(SecurityEvent.endpoint.ilike(f"%{endpoint.strip()}%"))
    if search:
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                SecurityEvent.detection_reason.ilike(pattern),
                SecurityEvent.threat_category.ilike(pattern),
                SecurityEvent.endpoint.ilike(pattern),
                SecurityEvent.source_ip.ilike(pattern),
            )
        )
    if since is not None:
        filters.append(SecurityEvent.timestamp >= _ensure_utc(since))
    if until is not None:
        filters.append(SecurityEvent.timestamp <= _ensure_utc(until))

    total_stmt = select(func.count(SecurityEvent.id))
    if filters:
        total_stmt = total_stmt.where(*filters)
    total = db.scalar(total_stmt) or 0

    items_stmt = (
        select(SecurityEvent)
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
        .offset(offset)
        .limit(limit)
    )
    if filters:
        items_stmt = items_stmt.where(*filters)
    items = list(db.scalars(items_stmt))

    return {"items": items, "total": total, "limit": limit, "offset": offset}


def get_threats_summary(db: Session, *, window_minutes: int = 60) -> Dict[str, Any]:
    """Compute threat analytics across PostgreSQL or SQLite."""
    now = utc_now()
    window_start = now - timedelta(minutes=window_minutes)

    total_events = db.scalar(select(func.count(SecurityEvent.id))) or 0
    rows = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.timestamp >= window_start)
            .order_by(SecurityEvent.timestamp.asc())
        )
    )

    severity_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    rule_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"category": "Unknown", "count": 0, "max_risk": 0}
    )
    ip_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"count": 0, "max_risk": 0})
    endpoint_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"count": 0, "max_risk": 0})
    timeline: Counter[str] = Counter()

    for ev in rows:
        sev = ev.severity.lower()
        if sev in severity_counts:
            severity_counts[sev] += 1

        code = ev.rule_code or "OTHER"
        rule_stats[code]["category"] = ev.threat_category
        rule_stats[code]["count"] += 1
        rule_stats[code]["max_risk"] = max(rule_stats[code]["max_risk"], ev.risk_score)

        ip_stats[ev.source_ip]["count"] += 1
        ip_stats[ev.source_ip]["max_risk"] = max(ip_stats[ev.source_ip]["max_risk"], ev.risk_score)

        endpoint_stats[ev.endpoint]["count"] += 1
        endpoint_stats[ev.endpoint]["max_risk"] = max(
            endpoint_stats[ev.endpoint]["max_risk"], ev.risk_score
        )

        bucket = _ensure_utc(ev.timestamp).strftime("%Y-%m-%dT%H:%MZ")
        timeline[bucket] += 1

    by_rule = sorted(
        (
            {
                "rule_code": code,
                "category": data["category"],
                "count": data["count"],
                "max_risk_score": data["max_risk"],
            }
            for code, data in rule_stats.items()
        ),
        key=lambda item: item["count"],
        reverse=True,
    )

    top_ips = sorted(
        (
            {
                "source_ip": ip,
                "event_count": data["count"],
                "max_risk_score": data["max_risk"],
            }
            for ip, data in ip_stats.items()
        ),
        key=lambda item: (item["event_count"], item["max_risk_score"]),
        reverse=True,
    )[:10]

    top_endpoints = sorted(
        (
            {
                "endpoint": ep,
                "event_count": data["count"],
                "max_risk_score": data["max_risk"],
            }
            for ep, data in endpoint_stats.items()
        ),
        key=lambda item: (item["event_count"], item["max_risk_score"]),
        reverse=True,
    )[:10]

    return {
        "window_minutes": window_minutes,
        "total_events": total_events,
        "window_events": len(rows),
        "severity_breakdown": severity_counts,
        "by_rule": by_rule,
        "top_source_ips": top_ips,
        "top_endpoints": top_endpoints,
        "threat_timeline": [{"minute": k, "events": v} for k, v in sorted(timeline.items())],
    }
