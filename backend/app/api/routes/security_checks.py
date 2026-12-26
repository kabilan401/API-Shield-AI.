"""Safe controlled local security validation endpoints for API6, API7, API8, and API10."""

from datetime import timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_user, require_roles
from app.db.base import utc_now
from app.db.session import get_db
from app.models.api_request import ApiRequest
from app.models.user import User
from app.schemas.threats import (
    ConfigAuditResponse,
    SensitiveFlowRequest,
    SensitiveFlowResponse,
    SSRFValidationRequest,
    SSRFValidationResponse,
    UpstreamValidationRequest,
    UpstreamValidationResponse,
)
from app.services.audit import record_security_event
from app.services.detection import get_rule, run_config_audit, validate_upstream_payload
from app.services.url_validator import validate_outbound_url

router = APIRouter(prefix="/api/security-checks", tags=["Security Validation & Audits"])


@router.post("/validate-url", response_model=SSRFValidationResponse)
def check_outbound_url_ssrf(
    payload: SSRFValidationRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SSRFValidationResponse:
    """Validate an outbound URL against SSRF rules (API7) without making any network call."""
    is_safe, reason = validate_outbound_url(payload.url, resolve_dns=False)
    if not is_safe:
        record_security_event(
            db,
            threat_category="Server-Side Request Forgery",
            rule_code="API7",
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
            http_method=request.method,
            severity="critical",
            risk_score=90,
            detection_reason=f"SSRF attempt blocked for URL target: {reason}",
            action_taken="blocked",
            user_id=current_user.id,
            metadata_json={"target_url": payload.url[:256]},
        )
        return SSRFValidationResponse(
            url=payload.url,
            is_safe=False,
            reason=reason,
            risk_score=90,
            rule_code="API7",
        )

    return SSRFValidationResponse(
        url=payload.url,
        is_safe=True,
        reason=reason,
        risk_score=0,
        rule_code=None,
    )


@router.post("/validate-upstream", response_model=UpstreamValidationResponse)
def check_upstream_payload(
    payload: UpstreamValidationRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UpstreamValidationResponse:
    """Safely validate a simulated third-party upstream API response (API10)."""
    is_safe, violations, risk_score = validate_upstream_payload(payload.payload, db)
    if not is_safe:
        record_security_event(
            db,
            threat_category="Unsafe Consumption of APIs",
            rule_code="API10",
            source_ip=get_client_ip(request),
            endpoint=request.url.path,
            http_method=request.method,
            severity="high",
            risk_score=risk_score,
            detection_reason=(
                f"Unsafe payload from simulated provider '{payload.provider}': "
                f"{'; '.join(violations)}"
            ),
            action_taken="rejected_unsafe_payload",
            user_id=current_user.id,
            metadata_json={"provider": payload.provider, "violation_count": len(violations)},
        )
        return UpstreamValidationResponse(
            provider=payload.provider,
            is_safe=False,
            violations=violations,
            risk_score=risk_score,
            rule_code="API10",
        )

    return UpstreamValidationResponse(
        provider=payload.provider,
        is_safe=True,
        violations=[],
        risk_score=0,
        rule_code=None,
    )


@router.get("/config-audit", response_model=ConfigAuditResponse)
def config_audit(
    _admin: User = Depends(require_roles("admin")),
) -> dict:
    """Admin-only: inspect live runtime configuration for API8 misconfigurations."""
    return run_config_audit()


@router.post("/sensitive-flow", response_model=SensitiveFlowResponse)
def simulate_sensitive_business_flow(
    payload: SensitiveFlowRequest,
    request: Request,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SensitiveFlowResponse:
    """Controlled local endpoint representing a sensitive business flow (API6 monitoring)."""
    rule = get_rule(db, "API6")
    cfg = (rule.threshold_config if rule else None) or {}
    threshold = int(cfg.get("max_flow_attempts_per_minute", 5))
    window_sec = int(cfg.get("window_seconds", 60))

    source_ip = get_client_ip(request)
    cutoff = utc_now() - timedelta(seconds=window_sec)
    previous_hits = (
        db.scalar(
            select(func.count(ApiRequest.id)).where(
                ApiRequest.source_ip == source_ip,
                ApiRequest.path == request.url.path,
                ApiRequest.method == "POST",
                ApiRequest.timestamp >= cutoff,
            )
        )
        or 0
    )
    current_attempt = previous_hits + 1
    abuse_detected = current_attempt > threshold

    return SensitiveFlowResponse(
        flow_name=payload.flow_name,
        status="flagged_abuse" if abuse_detected else "accepted",
        recent_attempts_in_window=current_attempt,
        threshold=threshold,
        abuse_detected=abuse_detected,
    )
