"""Export all ORM models so Alembic discovers every table cleanly."""

from app.models.api_endpoint import ApiEndpoint
from app.models.api_request import ApiRequest
from app.models.blocked_ip import BlockedIP
from app.models.detection_rule import DetectionRule
from app.models.incident import Incident
from app.models.model_prediction import ModelPrediction
from app.models.resource import ProtectedResource
from app.models.security_event import SecurityEvent
from app.models.user import User

__all__ = [
    "User",
    "ProtectedResource",
    "ApiEndpoint",
    "ApiRequest",
    "DetectionRule",
    "SecurityEvent",
    "Incident",
    "BlockedIP",
    "ModelPrediction",
]
