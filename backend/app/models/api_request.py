"""API traffic request log ORM model."""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, utc_now


class ApiRequest(Base):
    """Stores metadata for monitored HTTP requests."""

    __tablename__ = "api_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    source_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    method: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    path: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    endpoint_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("api_endpoints.id", ondelete="SET NULL"), index=True, nullable=True
    )
    user_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    status_code: Mapped[int] = mapped_column(Integer, index=True, nullable=False)
    response_time_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    request_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    user_agent: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    is_blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    anomaly_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
