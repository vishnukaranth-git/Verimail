from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class EmailAnalysisRequest(BaseModel):
    text: str = Field(min_length=1, max_length=200_000)
    subject: str | None = Field(default=None, max_length=10_000)
    sender_email: str | None = Field(default=None, max_length=320)
    reply_to: str | None = Field(default=None, max_length=320)
    claimed_company: str | None = Field(default=None, max_length=300)
    urls: list[str] = Field(default_factory=list, max_length=100)

    @property
    def combined_text(self) -> str:
        components = [part for part in (self.subject, self.text) if part]
        if self.urls:
            components.append("Links: " + " ".join(self.urls))
        return "\n".join(components)


class EvidenceItem(BaseModel):
    category: str
    phrase: str
    context: str


class AIAnalysisResponse(BaseModel):
    prediction: Literal["legitimate", "suspicious"]
    confidence: float = Field(ge=0, le=1)
    suspicious_probability: float = Field(ge=0, le=1)
    threshold: float = Field(ge=0.5, le=0.99)
    detected_category: str | None = None
    detected_categories: list[str]
    suspicious_phrases: list[str]
    evidence: list[EvidenceItem]
    explanation: str
    model_version: str


class AIModelInfoResponse(BaseModel):
    available: bool
    model_version: str | None = None
    created_at: datetime | None = None
    threshold: float | None = None
    training_examples: int | None = None
