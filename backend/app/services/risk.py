"""Composite 0-100 Risk Analysis Engine combining rules, behavior, auth, and ML."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.models.api_request import ApiRequest
from app.models.blocked_ip import BlockedIP
from app.models.model_prediction import ModelPrediction
from app.models.security_event import SecurityEvent


def classify_risk_level(score: int) -> str:
    """Map numeric risk score (0-100) to standard APIShield risk level."""
    clamped = max(0, min(100, int(score)))
    if clamped >= 80:
        return "critical"
    if clamped >= 60:
        return "high"
    if clamped >= 30:
        return "medium"
    return "low"


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_ip_currently_blocked(db: Session, ip_address: str) -> bool:
    now = utc_now()
    rec = db.scalar(
        select(BlockedIP).where(
            BlockedIP.ip_address == ip_address,
            BlockedIP.is_active.is_(True),
        )
    )
    if rec is None:
        return False
    if rec.expires_at is not None and _ensure_utc(rec.expires_at) <= now:
        return False
    return True


def assess_ip_risk(
    db: Session,
    *,
    source_ip: str,
    window_minutes: int = 60,
) -> Dict[str, Any]:
    """Compute an explainable 0-100 risk score for a single source IP."""
    cutoff = utc_now() - timedelta(minutes=window_minutes)
    factors: List[Dict[str, Any]] = []
    score = 0

    events = list(
        db.scalars(
            select(SecurityEvent).where(
                SecurityEvent.source_ip == source_ip,
                SecurityEvent.timestamp >= cutoff,
            )
        )
    )
    requests = list(
        db.scalars(
            select(ApiRequest).where(
                ApiRequest.source_ip == source_ip,
                ApiRequest.timestamp >= cutoff,
            )
        )
    )
    latest_pred = db.scalar(
        select(ModelPrediction)
        .where(
            ModelPrediction.source_ip == source_ip,
            ModelPrediction.timestamp >= cutoff,
        )
        .order_by(ModelPrediction.timestamp.desc())
        .limit(1)
    )

    # 1) Rule-based detections & threat severity (up to 45 points).
    if events:
        max_sev_map = {"low": 8, "medium": 18, "high": 28, "critical": 35}
        max_sev_points = max(max_sev_map.get(ev.severity.lower(), 10) for ev in events)
        distinct_rules = sorted({ev.rule_code for ev in events if ev.rule_code})
        breadth_bonus = min(max(len(distinct_rules) - 1, 0) * 5, 10)
        rule_points = min(max_sev_points + breadth_bonus, 45)
        score += rule_points
        factors.append(
            {
                "factor": "Rule-Based Threat Detections",
                "points": rule_points,
                "detail": (
                    f"{len(events)} security event(s) across rule(s) "
                    f"{', '.join(distinct_rules) or 'general'}."
                ),
            }
        )

    # 2) Authentication failures (API2, up to 20 points).
    failed_auth = sum(1 for ev in events if ev.rule_code == "API2")
    if failed_auth > 0:
        auth_points = min(failed_auth * 4, 20)
        score += auth_points
        factors.append(
            {
                "factor": "Authentication Failures",
                "points": auth_points,
                "detail": f"{failed_auth} failed/invalid authentication event(s) recorded.",
            }
        )

    # 3) Request behavior: error rate & volume (up to 15 points).
    if requests:
        error_count = sum(1 for r in requests if r.status_code >= 400)
        error_rate = error_count / len(requests)
        behavior_points = 0
        details: List[str] = []
        if error_rate >= 0.4 and error_count >= 2:
            behavior_points += 10
            details.append(f"high error rate ({round(error_rate * 100, 1)}%)")
        elif error_rate >= 0.2 and error_count >= 2:
            behavior_points += 5
            details.append(f"elevated error rate ({round(error_rate * 100, 1)}%)")
        if len(requests) >= 30:
            behavior_points += 5
            details.append(f"high volume ({len(requests)} reqs/{window_minutes}m)")
        if behavior_points > 0:
            score += behavior_points
            factors.append(
                {
                    "factor": "Abnormal Request Behavior",
                    "points": behavior_points,
                    "detail": "; ".join(details).capitalize() + ".",
                }
            )

    # 4) Machine learning anomaly score (up to 20 points).
    latest_anom_score: Optional[float] = None
    if latest_pred is not None:
        latest_anom_score = float(latest_pred.anomaly_score)
        if latest_pred.is_anomaly:
            ml_points = max(12, min(20, int(round(latest_anom_score * 22))))
            score += ml_points
            factors.append(
                {
                    "factor": "Isolation Forest ML Anomaly",
                    "points": ml_points,
                    "detail": (
                        f"Model flagged anomalous behavior (anomaly_score={latest_anom_score:.3f})."
                    ),
                }
            )

    total_score = min(100, max(0, score))
    level = classify_risk_level(total_score)

    if factors:
        summary_parts = [f"{f['factor']} (+{f['points']})" for f in factors]
        explanation = f"Risk score {total_score}/100 ({level.upper()}): {', '.join(summary_parts)}."
    else:
        explanation = f"Risk score 0/100 (LOW): No suspicious activity observed in the last {window_minutes}m."

    return {
        "source_ip": source_ip,
        "risk_score": total_score,
        "risk_level": level,
        "factors": factors,
        "explanation": explanation,
        "recent_event_count": len(events),
        "failed_auth_attempts": failed_auth,
        "latest_anomaly_score": latest_anom_score,
        "is_blocked": _is_ip_currently_blocked(db, source_ip),
    }


def get_risk_summary(db: Session, *, window_minutes: int = 60) -> Dict[str, Any]:
    """Return global request risk distribution and top risky source IPs."""
    cutoff = utc_now() - timedelta(minutes=window_minutes)
    req_rows = list(
        db.scalars(
            select(ApiRequest).where(ApiRequest.timestamp >= cutoff)
        )
    )

    dist = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    scores: List[int] = []
    for r in req_rows:
        lvl = classify_risk_level(r.risk_score)
        dist[lvl] += 1
        scores.append(int(r.risk_score))

    avg_score = round(sum(scores) / len(scores), 2) if scores else 0.0
    max_score = max(scores, default=0)

    # Gather unique active IPs from both requests and security events.
    event_ips = set(
        db.scalars(
            select(SecurityEvent.source_ip).where(SecurityEvent.timestamp >= cutoff).distinct()
        )
    )
    req_ips = {r.source_ip for r in req_rows}
    all_ips = sorted(event_ips | req_ips)

    assessments = [
        assess_ip_risk(db, source_ip=ip, window_minutes=window_minutes)
        for ip in all_ips
    ]
    assessments.sort(key=lambda item: (item["risk_score"], item["recent_event_count"]), reverse=True)

    return {
        "window_minutes": window_minutes,
        "avg_request_risk_score": avg_score,
        "max_request_risk_score": max_score,
        "request_risk_distribution": dist,
        "high_risk_requests": dist["high"],
        "critical_risk_requests": dist["critical"],
        "top_risky_ips": assessments[:10],
    }
