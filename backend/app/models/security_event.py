"""Security event audit ORM model."""

from datetime import datetime
from typing import Any, Dict, Optional

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, JSONType, utc_now


class SecurityEvent(Base):
    """Records detected security events (auth failures, BOLA, BFLA, rule hits)."""

    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    threat_category: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    rule_code: Mapped[Optional[str]] = mapped_column(String(32), index=True, nullable=True)
    source_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    endpoint: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    http_method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    api_request_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("api_requests.id", ondelete="SET NULL"), index=True, nullable=True
    )
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False, default="medium")
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    detection_reason: Mapped[str] = mapped_column(Text, nullable=False)
    action_taken: Mapped[str] = mapped_column(String(64), nullable=False, default="logged")
    metadata_json: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONType, nullable=True)
