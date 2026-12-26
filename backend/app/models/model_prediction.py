"""ML anomaly detection prediction ORM model."""

from datetime import datetime
from typing import Any, Dict, Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, JSONType, utc_now


class ModelPrediction(Base):
    """Stores Isolation Forest anomaly detection outputs and feature snapshots."""

    __tablename__ = "model_predictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    api_request_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("api_requests.id", ondelete="SET NULL"), index=True, nullable=True
    )
    source_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    model_name: Mapped[str] = mapped_column(
        String(64), nullable=False, default="IsolationForest"
    )
    model_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0.0")
    is_anomaly: Mapped[bool] = mapped_column(Boolean, index=True, nullable=False, default=False)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    features_json: Mapped[Dict[str, Any]] = mapped_column(JSONType, nullable=False)
    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
