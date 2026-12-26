"""Automated prevention service: IP blocking, safe rate limiting, and lockout guards."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging_config import get_audit_logger
from app.db.base import utc_now
from app.models.api_request import ApiRequest
from app.models.blocked_ip import BlockedIP
from app.services.incidents import create_or_update_incident

audit_logger = get_audit_logger()


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class PreventionPolicy:
    """Thread-safe runtime prevention configuration with safe defaults."""

    def __init__(self) -> None:
        self._lock = Lock()
        self.rate_limit_enabled: bool = True
        self.rate_limit_per_minute: int = 120
        self.auto_block_enabled: bool = True
        self.auto_block_risk_threshold: int = 85
        self.auto_block_duration_minutes: int = 15
        self.incident_risk_threshold: int = 60
        # Protected local/demo IPs are never auto-blocked to prevent admin lockout.
        self.protected_ips: List[str] = ["127.0.0.1", "::1"]
        self._request_buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def as_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "rate_limit_enabled": self.rate_limit_enabled,
                "rate_limit_per_minute": self.rate_limit_per_minute,
                "auto_block_enabled": self.auto_block_enabled,
                "auto_block_risk_threshold": self.auto_block_risk_threshold,
                "auto_block_duration_minutes": self.auto_block_duration_minutes,
                "incident_risk_threshold": self.incident_risk_threshold,
                "protected_ips": list(self.protected_ips),
            }

    def update(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            for key, value in updates.items():
                if value is not None and hasattr(self, key):
                    if key == "protected_ips":
                        setattr(self, key, sorted({ip.strip() for ip in value if ip.strip()}))
                    else:
                        setattr(self, key, value)
        return self.as_dict()

    def is_protected(self, ip_address: str) -> bool:
        with self._lock:
            return ip_address in self.protected_ips

    def check_rate_limit(self, ip_address: str, now_ts: float) -> Tuple[bool, int]:
        """Return (is_limited, current_count_in_last_60s)."""
        with self._lock:
            if not self.rate_limit_enabled:
                return False, 0
            bucket = self._request_buckets[ip_address]
            cutoff = now_ts - 60.0
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.rate_limit_per_minute:
                return True, len(bucket)
            bucket.append(now_ts)
            return False, len(bucket)

    def reset_rate_limiter(self) -> None:
        """Clear in-memory rate-limit sliding windows (useful for tests/admin reset)."""
        with self._lock:
            self._request_buckets.clear()


policy = PreventionPolicy()


def get_active_block(db: Session, ip_address: str) -> Optional[BlockedIP]:
    """Return active non-expired block record, automatically expiring stale blocks."""
    record = db.scalar(
        select(BlockedIP).where(
            BlockedIP.ip_address == ip_address,
            BlockedIP.is_active.is_(True),
        )
    )
    if record is None:
        return None

    now = utc_now()
    if record.expires_at is not None and _ensure_utc(record.expires_at) <= now:
        record.is_active = False
        record.unblocked_at = now
        db.commit()
        return None
    return record


def block_ip_address(
    db: Session,
    *,
    ip_address: str,
    reason: str,
    blocked_by: str = "automated",
    duration_minutes: Optional[int] = 15,
    is_automated: bool = False,
) -> Optional[BlockedIP]:
    """Block an IP temporarily or indefinitely; guards protected IPs from auto-block."""
    ip_clean = ip_address.strip()
    if is_automated and (not policy.auto_block_enabled or policy.is_protected(ip_clean)):
        return None

    now = utc_now()
    expires_at = now + timedelta(minutes=duration_minutes) if duration_minutes else None

    existing = db.scalar(select(BlockedIP).where(BlockedIP.ip_address == ip_clean))
    if existing is None:
        record = BlockedIP(
            ip_address=ip_clean,
            reason=reason,
            blocked_by=blocked_by[:120],
            is_active=True,
            blocked_at=now,
            expires_at=expires_at,
            unblocked_at=None,
            unblocked_by_id=None,
        )
        db.add(record)
    else:
        existing.reason = reason
        existing.blocked_by = blocked_by[:120]
        existing.is_active = True
        existing.blocked_at = now
        existing.expires_at = expires_at
        existing.unblocked_at = None
        existing.unblocked_by_id = None
        record = existing

    db.commit()
    db.refresh(record)

    audit_logger.warning(
        "IP address blocked",
        extra={
            "event_data": {
                "ip_address": record.ip_address,
                "blocked_by": record.blocked_by,
                "expires_at": record.expires_at.isoformat() if record.expires_at else None,
                "reason": record.reason,
            }
        },
    )
    return record


def unblock_ip_address(
    db: Session,
    *,
    ip_address: str,
    unblocked_by_user_id: Optional[int],
) -> Optional[BlockedIP]:
    record = db.scalar(select(BlockedIP).where(BlockedIP.ip_address == ip_address.strip()))
    if record is None:
        return None

    now = utc_now()
    record.is_active = False
    record.unblocked_at = now
    record.unblocked_by_id = unblocked_by_user_id
    db.commit()
    db.refresh(record)
    return record


def list_blocked_ips(db: Session, *, active_only: bool = False) -> Dict[str, Any]:
    stmt = select(BlockedIP).order_by(BlockedIP.is_active.desc(), BlockedIP.blocked_at.desc())
    items = list(db.scalars(stmt))

    # Lazily expire overdue temporary blocks on read.
    now = utc_now()
    dirty = False
    for rec in items:
        if rec.is_active and rec.expires_at is not None and _ensure_utc(rec.expires_at) <= now:
            rec.is_active = False
            rec.unblocked_at = now
            dirty = True
    if dirty:
        db.commit()

    active_count = sum(1 for rec in items if rec.is_active)
    if active_only:
        items = [rec for rec in items if rec.is_active]

    return {
        "items": items,
        "total": len(items),
        "active_count": active_count,
    }


def record_blocked_request_and_incident(
    session_factory: Callable[[], Session],
    *,
    source_ip: str,
    method: str,
    path: str,
    status_code: int,
    reason: str,
    threat_category: str,
    risk_score: int,
    prevention_action: str,
) -> None:
    """Persist rejected/rate-limited request metadata and create an incident."""
    db = session_factory()
    try:
        db.add(
            ApiRequest(
                timestamp=utc_now(),
                source_ip=source_ip[:64],
                method=method.upper()[:16],
                path=path[:512],
                status_code=status_code,
                response_time_ms=0.0,
                request_size_bytes=0,
                risk_score=risk_score,
                risk_level="critical" if risk_score >= 80 else "high",
                is_blocked=True,
            )
        )
        db.commit()
        create_or_update_incident(
            db,
            threat_category=threat_category,
            source_ip=source_ip,
            affected_endpoint=path,
            risk_score=risk_score,
            detection_reason=reason,
            prevention_action=prevention_action,
        )
    except Exception as exc:
        db.rollback()
        audit_logger.error(
            "Failed to record blocked request",
            extra={"event_data": {"error_type": type(exc).__name__}},
        )
    finally:
        db.close()


def check_request_prevention(
    session_factory: Callable[[], Session], *, source_ip: str
) -> Optional[Tuple[int, str, str, int, str]]:
    """Check active IP block before rate limiting.

    Returns None if allowed, else (status_code, detail, category, risk_score, action).
    """
    db = session_factory()
    try:
        block = get_active_block(db, source_ip)
        if block is not None:
            return (
                403,
                f"Access denied: IP address '{source_ip}' is temporarily blocked ({block.reason}).",
                "Blocked Source IP",
                90,
                "blocked_ip_rejected_403",
            )
        return None
    except Exception:
        return None
    finally:
        db.close()


def count_active_blocked_ips(db: Session) -> int:
    return (
        db.scalar(select(func.count(BlockedIP.id)).where(BlockedIP.is_active.is_(True))) or 0
    )
