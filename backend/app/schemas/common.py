"""Common response schemas."""

from datetime import datetime

from pydantic import BaseModel


class RootResponse(BaseModel):
    service: str
    status: str
    version: str
    phase: str
    docs_url: str


class HealthResponse(BaseModel):
    status: str
    database: str
    timestamp: datetime


class MessageResponse(BaseModel):
    message: str
