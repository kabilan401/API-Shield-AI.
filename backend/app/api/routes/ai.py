"""Phase 5 AI anomaly detection REST endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models.user import User
from app.schemas.ai import (
    AIAnalyzeRequest,
    AIAnalyzeResponse,
    ModelStatusResponse,
    ModelTrainRequest,
    PredictionListResponse,
)
from app.services.ml_detector import (
    analyze_traffic,
    get_model_status,
    query_predictions,
    train_and_save_model,
)

router = APIRouter(prefix="/api/ai", tags=["AI Anomaly Detection"])


@router.post("/analyze", response_model=AIAnalyzeResponse)
def analyze_api_traffic(
    payload: AIAnalyzeRequest,
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Analyze live DB traffic for an IP or a provided feature snapshot using Isolation Forest."""
    manual = payload.features.model_dump() if payload.features is not None else None
    return analyze_traffic(
        db,
        source_ip=payload.source_ip,
        window_minutes=payload.window_minutes,
        manual_features=manual,
        api_request_id=payload.api_request_id,
    )


@router.get("/model-status", response_model=ModelStatusResponse)
def model_status(
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """Return Isolation Forest metadata, evaluation metrics, and prediction summary."""
    return get_model_status(db)


@router.post("/train", response_model=ModelStatusResponse)
def train_model(
    payload: ModelTrainRequest,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict:
    """Admin-only: train and evaluate the Isolation Forest model and save artifacts."""
    train_and_save_model(
        db if payload.include_db_traffic else None,
        contamination=payload.contamination,
        include_db_traffic=payload.include_db_traffic,
        random_state=payload.random_state,
    )
    return get_model_status(db)


@router.get("/predictions", response_model=PredictionListResponse)
def list_predictions(
    is_anomaly: Optional[bool] = Query(default=None),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _authorized: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
) -> dict:
    """List persisted Isolation Forest predictions with filtering and summary metrics."""
    return query_predictions(
        db,
        is_anomaly=is_anomaly,
        source_ip=source_ip,
        limit=limit,
        offset=offset,
    )
