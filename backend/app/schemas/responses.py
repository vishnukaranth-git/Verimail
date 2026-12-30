from typing import Any

from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    code: str
    message: str
    details: Any | None = None


class ErrorResponse(BaseModel):
    error: ErrorDetail


class HealthComponent(BaseModel):
    status: str


class HealthResponse(BaseModel):
    status: str
    app: str
    version: str
    components: dict[str, HealthComponent] = Field(default_factory=dict)
