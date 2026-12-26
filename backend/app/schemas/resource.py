"""Schemas for user-owned protected resources (BOLA authorization checks)."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

EnvironmentType = Literal["development", "staging", "production"]
SensitivityLevel = Literal["low", "medium", "high", "critical"]


class ProtectedResourceCreate(BaseModel):
    """Rejects owner_id injection via extra='forbid'."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=1000)
    environment: EnvironmentType = "development"
    sensitivity: SensitivityLevel = "medium"


class ProtectedResourceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=1000)
    environment: Optional[EnvironmentType] = None
    sensitivity: Optional[SensitivityLevel] = None


class ProtectedResourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: Optional[str] = None
    environment: EnvironmentType
    sensitivity: SensitivityLevel
    owner_id: int
    created_at: datetime
    updated_at: datetime
