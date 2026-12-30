from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
RiskLevel = Literal["low", "medium", "high", "critical"]
ScanStatus = Literal["completed", "failed", "password_protected", "corrupted"]


class AttachmentFinding(BaseModel):
    code: str
    category: Literal[
        "suspicious_phrase",
        "payment_request",
        "entity_risk",
        "sender_inconsistency",
        "missing_company_details",
        "document_security",
        "ai_detection",
    ]
    severity: Severity
    title: str
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class ExtractedEntities(BaseModel):
    upi_ids: list[str] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    money_amounts: list[str] = Field(default_factory=list)


class AiSignalSummary(BaseModel):
    code: str
    message: str
    severity: str


class AiAssessment(BaseModel):
    engine: str = "verimail_email_scan"
    risk_level: str
    risk_score: int = Field(ge=0, le=100)
    signals: list[AiSignalSummary] = Field(default_factory=list)
    summary: str


class AttachmentMetadata(BaseModel):
    filename: str
    extension: str
    content_type: str | None = None
    detected_type: str
    size_bytes: int = Field(ge=0)
    sha256: str
    page_count: int | None = Field(default=None, ge=0)
    char_count: int = Field(default=0, ge=0)
    password_protected: bool = False
    corrupted: bool = False
    extraction_method: str


class AttachmentScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    filename: str
    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100)
    summary: str
    metadata: AttachmentMetadata
    extracted_text_preview: str = ""
    entities: ExtractedEntities = Field(default_factory=ExtractedEntities)
    findings: list[AttachmentFinding] = Field(default_factory=list)
    ai_assessment: AiAssessment | None = None
    retained: bool = False
    scanned_at: datetime
    error: str | None = None
