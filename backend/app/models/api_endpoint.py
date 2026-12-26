"""API endpoint inventory ORM model."""

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, utc_now


class ApiEndpoint(Base):
    """Tracks discovered and documented API endpoints."""

    __tablename__ = "api_endpoints"
    __table_args__ = (UniqueConstraint("path", "method", name="uq_api_endpoints_path_method"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    path: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    method: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    is_documented: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    requires_auth: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expected_role: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    request_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unexpected_access_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )
