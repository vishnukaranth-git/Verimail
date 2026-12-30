from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

IndicatorType = Literal[
    "email",
    "domain",
    "phone",
    "upi_id",
    "url",
    "impersonation_domain",
    "recruiter_identity",
]

ReportCategory = Literal[
    "job_scam",
    "internship_scam",
    "phishing",
    "impersonation",
    "fee_fraud",
    "upi_fraud",
    "other",
]

ReportStatus = Literal["pending", "verified", "rejected", "appealed", "upheld", "overturned"]
VerificationStatus = Literal["unverified", "under_review", "suspicious", "confirmed_fraud", "disputed", "cleared"]
ReviewAction = Literal["verify", "reject", "appeal", "uphold", "overturn"]


class EvidenceInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    evidence_type: Literal[
        "header_auth",
        "domain_intelligence",
        "url_analysis",
        "attachment_scan",
        "user_signal",
        "admin_note",
    ] = "user_signal"
    evidence_code: str = Field(min_length=2, max_length=100)
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    summary: str = Field(min_length=3, max_length=500)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ReportCreateRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    indicator_type: IndicatorType
    value: str = Field(min_length=3, max_length=1024)
    category: ReportCategory
    reason_summary: str = Field(min_length=5, max_length=500)
    claimed_company: str | None = Field(default=None, max_length=160)
    consent_given: bool
    consent_version: str = Field(default="1.0", max_length=32)
    reporter_id: str = Field(default="anonymous", min_length=1, max_length=255)
    submission_channel: str = Field(default="api", max_length=32)
    evidence: list[EvidenceInput] = Field(default_factory=list, max_length=20)


class EvidenceResponse(BaseModel):
    id: str
    evidence_type: str
    evidence_code: str
    severity: str
    summary: str
    created_at: datetime


class IndicatorPublicResponse(BaseModel):
    """Privacy-safe public representation (never exposes reporter hashes or private user data)."""

    id: str
    indicator_type: str
    normalized_value: str
    display_value: str
    first_seen_at: datetime
    last_seen_at: datetime
    report_count: int
    unique_reporter_count: int
    confidence_score: float
    verification_status: str
    risk_summary: str | None = None
    evidence: list[EvidenceResponse] = Field(default_factory=list)


class ReportSubmitResponse(BaseModel):
    report_id: str
    indicator_id: str
    indicator_type: str
    normalized_value: str
    report_status: str
    verification_status: str
    confidence_score: float
    report_count: int
    message: str


class IntelligenceCheckResponse(BaseModel):
    found: bool
    query_count: int
    indicators: list[IndicatorPublicResponse] = Field(default_factory=list)
    notice: str = (
        "A single unverified report never classifies an identifier as confirmed fraud. "
        "No private user data or complete victim email contents are stored or exposed."
    )


class DomainIntelligenceRegistryResponse(BaseModel):
    domain: str
    is_verified_company_domain: bool
    verified_company_name: str | None = None
    indicators: list[IndicatorPublicResponse] = Field(default_factory=list)
    related_email_count: int = 0
    related_url_count: int = 0


class IntelligenceStatisticsResponse(BaseModel):
    total_indicators: int
    total_reports: int
    pending_reports: int
    verified_reports: int
    rejected_reports: int
    appealed_reports: int
    total_verified_companies: int
    total_verified_domains: int
    indicators_by_type: dict[str, int] = Field(default_factory=dict)
    indicators_by_status: dict[str, int] = Field(default_factory=dict)


class AdminReviewRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    action: ReviewAction
    reviewed_by: str = Field(min_length=2, max_length=120)
    review_notes: str = Field(min_length=3, max_length=500)
    appeal_reason: str | None = Field(default=None, max_length=500)


class AdminReviewResponse(BaseModel):
    report_id: str
    indicator_id: str
    report_status: str
    verification_status: str
    confidence_score: float
    reviewed_by: str
    reviewed_at: datetime
    message: str
