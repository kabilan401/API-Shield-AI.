"""Pydantic schemas for Phase 5 AI anomaly detection (Isolation Forest)."""

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class TrafficFeatures(BaseModel):
    """7-feature behavioral vector extracted from API traffic."""

    model_config = ConfigDict(extra="forbid")

    requests_per_minute: float = Field(ge=0.0, le=100000.0)
    failed_auth_attempts: float = Field(ge=0.0, le=10000.0)
    request_size_bytes: float = Field(ge=0.0, le=100000000.0)
    response_time_ms: float = Field(ge=0.0, le=600000.0)
    error_rate: float = Field(ge=0.0, le=1.0)
    endpoint_access_frequency: float = Field(ge=0.0, le=100000.0)
    unique_endpoints_ratio: float = Field(ge=0.0, le=1.0)


class AIAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_ip: Optional[str] = Field(default=None, max_length=64)
    window_minutes: int = Field(default=5, ge=1, le=1440)
    api_request_id: Optional[int] = Field(default=None, ge=1)
    features: Optional[TrafficFeatures] = None


class FeatureDeviation(BaseModel):
    feature: str
    value: float
    baseline_mean: float
    z_score: float
    direction: str


class AIAnalyzeResponse(BaseModel):
    prediction_id: int
    timestamp: datetime
    source_ip: str
    model_name: str
    model_version: str
    backend_engine: str
    is_anomaly: bool
    anomaly_score: float
    normalized_anomaly_risk: int
    features: TrafficFeatures
    top_deviations: List[FeatureDeviation]
    explanation: str
    disclaimer: str


class EvaluationMetrics(BaseModel):
    precision: float
    recall: float
    f1_score: float
    accuracy: float
    roc_auc: float
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int


class FeatureBaselineStat(BaseModel):
    mean: float
    std: float
    min: float
    max: float


class PredictionSummary(BaseModel):
    total_predictions: int
    anomalies_detected: int
    normal_count: int
    anomaly_rate_percent: float


class ModelStatusResponse(BaseModel):
    is_trained: bool
    model_name: str
    model_version: str
    backend_engine: str
    sklearn_available: bool
    sklearn_note: Optional[str] = None
    trained_at: Optional[datetime] = None
    training_samples: int
    validation_samples: int
    contamination: float
    feature_names: List[str]
    baseline_stats: Dict[str, FeatureBaselineStat]
    evaluation_metrics: Optional[EvaluationMetrics] = None
    prediction_summary: PredictionSummary
    disclaimer: str


class ModelTrainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    contamination: float = Field(default=0.05, ge=0.01, le=0.3)
    include_db_traffic: bool = True
    random_state: int = Field(default=42, ge=0, le=999999)


class ModelPredictionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    api_request_id: Optional[int] = None
    source_ip: str
    model_name: str
    model_version: str
    is_anomaly: bool
    anomaly_score: float
    features_json: Dict[str, float]
    explanation: Optional[str] = None


class PredictionListResponse(BaseModel):
    items: List[ModelPredictionOut]
    total: int
    limit: int
    offset: int
    summary: PredictionSummary
