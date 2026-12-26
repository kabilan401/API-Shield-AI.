"""API traffic logging, filtering, and analytics summary service."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging_config import get_audit_logger
from app.db.base import utc_now
from app.models.api_request import ApiRequest
from app.models.security_event import SecurityEvent
from app.services.detection import evaluate_request_rules, is_rule_enabled
from app.services.inventory import normalize_request_path, resolve_endpoint_for_request

audit_logger = get_audit_logger()


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def record_traffic_entry(
    session_factory: Callable[[], Session],
    *,
    source_ip: str,
    method: str,
    raw_path: str,
    route_template: Optional[str],
    is_documented_route: bool,
    status_code: int,
    response_time_ms: float,
    request_size_bytes: int,
    user_agent: Optional[str],
    user_id: Optional[int],
) -> None:
    """Persist HTTP traffic metadata, update API inventory, and flag API9 hits."""
    db = session_factory()
    try:
        normalized_path = normalize_request_path(raw_path)
        endpoint, is_undocumented, _is_unexpected = resolve_endpoint_for_request(
            db,
            method=method,
            raw_path=normalized_path,
            route_template=route_template,
            is_documented_route=is_documented_route,
            status_code=status_code,
        )

        traffic_row = ApiRequest(
            timestamp=utc_now(),
            source_ip=(source_ip or "unknown")[:64],
            method=method.upper()[:16],
            path=normalized_path,
            endpoint_id=endpoint.id,
            user_id=user_id,
            status_code=status_code,
            response_time_ms=max(0.0, round(response_time_ms, 2)),
            request_size_bytes=max(0, int(request_size_bytes)),
            user_agent=user_agent[:512] if user_agent else None,
            risk_score=0,
            risk_level="low",
            is_blocked=False,
            anomaly_score=None,
        )
        db.add(traffic_row)
        db.flush()

        # Record undocumented endpoint or disallowed HTTP method access (API9).
        if is_undocumented and is_rule_enabled(db, "API9"):
            reason = (
                f"Disallowed HTTP method '{method.upper()}' attempted on documented route "
                f"'{endpoint.path}'."
                if status_code == 405 and route_template
                else f"Access to undocumented API endpoint '{method.upper()} {endpoint.path}'."
            )
            severity = "medium" if status_code in (404, 405) else "high"
            risk_score = 45 if status_code in (404, 405) else 65
            traffic_row.risk_score = risk_score
            traffic_row.risk_level = "medium" if risk_score < 60 else "high"

            db.add(
                SecurityEvent(
                    timestamp=utc_now(),
                    threat_category="Improper API Inventory Management",
                    rule_code="API9",
                    source_ip=(source_ip or "unknown")[:64],
                    endpoint=normalized_path,
                    http_method=method.upper()[:16],
                    user_id=user_id,
                    api_request_id=traffic_row.id,
                    severity=severity,
                    risk_score=risk_score,
                    detection_reason=reason,
                    action_taken=f"logged_{status_code}",
                    metadata_json={
                        "inventory_path": endpoint.path,
                        "status_code": status_code,
                    },
                )
            )
            audit_logger.warning(
                "Undocumented or unexpected API endpoint access",
                extra={
                    "event_data": {
                        "rule_code": "API9",
                        "source_ip": source_ip,
                        "method": method.upper(),
                        "path": normalized_path,
                        "inventory_path": endpoint.path,
                        "status_code": status_code,
                    }
                },
            )

        # Evaluate passive inline OWASP rules (API4, API6, API8).
        evaluate_request_rules(db, traffic_row=traffic_row)

        db.commit()
    except Exception as exc:
        db.rollback()
        audit_logger.error(
            "Failed to record API traffic entry",
            extra={"event_data": {"error_type": type(exc).__name__, "path": raw_path}},
        )
    finally:
        db.close()


def query_traffic_logs(
    db: Session,
    *,
    source_ip: Optional[str] = None,
    method: Optional[str] = None,
    path: Optional[str] = None,
    status_code: Optional[int] = None,
    status_class: Optional[str] = None,
    is_blocked: Optional[bool] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    """Query monitored HTTP traffic with rich filtering and pagination."""
    filters = []
    if source_ip:
        filters.append(ApiRequest.source_ip == source_ip.strip())
    if method:
        filters.append(ApiRequest.method == method.upper().strip())
    if path:
        filters.append(ApiRequest.path.ilike(f"%{path.strip()}%"))
    if status_code is not None:
        filters.append(ApiRequest.status_code == status_code)
    if status_class:
        ranges = {
            "2xx": (200, 299),
            "3xx": (300, 399),
            "4xx": (400, 499),
            "5xx": (500, 599),
        }
        low, high = ranges[status_class]
        filters.append(ApiRequest.status_code >= low)
        filters.append(ApiRequest.status_code <= high)
    if is_blocked is not None:
        filters.append(ApiRequest.is_blocked == is_blocked)
    if since is not None:
        filters.append(ApiRequest.timestamp >= _ensure_utc(since))
    if until is not None:
        filters.append(ApiRequest.timestamp <= _ensure_utc(until))

    total_stmt = select(func.count(ApiRequest.id))
    if filters:
        total_stmt = total_stmt.where(*filters)
    total = db.scalar(total_stmt) or 0

    items_stmt = (
        select(ApiRequest)
        .order_by(ApiRequest.timestamp.desc(), ApiRequest.id.desc())
        .offset(offset)
        .limit(limit)
    )
    if filters:
        items_stmt = items_stmt.where(*filters)
    items = list(db.scalars(items_stmt))

    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    }


def get_traffic_summary(db: Session, *, window_minutes: int = 60) -> Dict[str, Any]:
    """Compute real-time traffic statistics across PostgreSQL or SQLite."""
    now = utc_now()
    window_start = now - timedelta(minutes=window_minutes)

    total_requests = db.scalar(select(func.count(ApiRequest.id))) or 0
    rows: List[ApiRequest] = list(
        db.scalars(
            select(ApiRequest)
            .where(ApiRequest.timestamp >= window_start)
            .order_by(ApiRequest.timestamp.asc())
        )
    )

    window_requests = len(rows)
    rpm = round(window_requests / max(window_minutes, 1), 2)

    s2xx = s3xx = s4xx = s5xx = other = 0
    blocked_requests = 0
    total_bytes = 0
    response_times: List[float] = []
    unique_ips = set()
    method_counts: Counter[str] = Counter()
    endpoint_stats: Dict[tuple[str, str], Dict[str, Any]] = defaultdict(
        lambda: {"count": 0, "errors": 0, "rt_sum": 0.0}
    )
    ip_stats: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {"count": 0, "errors": 0, "blocked": 0}
    )
    timeline_buckets: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {"requests": 0, "errors": 0}
    )

    for row in rows:
        code = row.status_code
        is_error = code >= 400
        if 200 <= code <= 299:
            s2xx += 1
        elif 300 <= code <= 399:
            s3xx += 1
        elif 400 <= code <= 499:
            s4xx += 1
        elif 500 <= code <= 599:
            s5xx += 1
        else:
            other += 1

        if row.is_blocked:
            blocked_requests += 1
        total_bytes += row.request_size_bytes
        response_times.append(row.response_time_ms)
        unique_ips.add(row.source_ip)
        method_counts[row.method] += 1

        ep_key = (row.path, row.method)
        endpoint_stats[ep_key]["count"] += 1
        endpoint_stats[ep_key]["rt_sum"] += row.response_time_ms
        if is_error:
            endpoint_stats[ep_key]["errors"] += 1

        ip_stats[row.source_ip]["count"] += 1
        if is_error:
            ip_stats[row.source_ip]["errors"] += 1
        if row.is_blocked:
            ip_stats[row.source_ip]["blocked"] += 1

        ts = _ensure_utc(row.timestamp)
        bucket_key = ts.strftime("%Y-%m-%dT%H:%MZ")
        timeline_buckets[bucket_key]["requests"] += 1
        if is_error:
            timeline_buckets[bucket_key]["errors"] += 1

    error_count = s4xx + s5xx
    error_rate = round((error_count / window_requests) * 100, 2) if window_requests else 0.0
    avg_rt = round(sum(response_times) / window_requests, 2) if window_requests else 0.0
    max_rt = round(max(response_times, default=0.0), 2)

    top_endpoints = sorted(
        (
            {
                "path": ep_path,
                "method": ep_method,
                "request_count": stats["count"],
                "error_count": stats["errors"],
                "avg_response_time_ms": round(stats["rt_sum"] / stats["count"], 2),
            }
            for (ep_path, ep_method), stats in endpoint_stats.items()
        ),
        key=lambda item: item["request_count"],
        reverse=True,
    )[:10]

    top_source_ips = sorted(
        (
            {
                "source_ip": ip,
                "request_count": stats["count"],
                "error_count": stats["errors"],
                "blocked_count": stats["blocked"],
            }
            for ip, stats in ip_stats.items()
        ),
        key=lambda item: item["request_count"],
        reverse=True,
    )[:10]

    traffic_timeline = [
        {
            "minute": minute,
            "requests": bucket["requests"],
            "errors": bucket["errors"],
        }
        for minute, bucket in sorted(timeline_buckets.items())
    ]

    return {
        "window_minutes": window_minutes,
        "total_requests": total_requests,
        "window_requests": window_requests,
        "requests_per_minute": rpm,
        "unique_source_ips": len(unique_ips),
        "blocked_requests": blocked_requests,
        "error_rate_percent": error_rate,
        "avg_response_time_ms": avg_rt,
        "max_response_time_ms": max_rt,
        "total_request_bytes": total_bytes,
        "status_breakdown": {
            "s2xx": s2xx,
            "s3xx": s3xx,
            "s4xx": s4xx,
            "s5xx": s5xx,
            "other": other,
        },
        "method_breakdown": dict(sorted(method_counts.items())),
        "top_endpoints": top_endpoints,
        "top_source_ips": top_source_ips,
        "traffic_timeline": traffic_timeline,
    }
