from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

RiskCategory = Literal["LOW RISK", "SUSPICIOUS", "HIGH RISK"]
Severity = Literal["info", "low", "medium", "high", "critical"]
AsyncJobStatus = Literal["queued", "in_progress", "completed", "failed"]


class SignalScore(BaseModel):
    signal: str
    score: int = Field(ge=0, le=100)
    weight: float = Field(ge=0.0, le=1.0)
    weighted_contribution: float = Field(ge=0.0)
    status: str


class RiskFinding(BaseModel):
    code: str
    category: str
    severity: Severity
    score_contribution: int = Field(default=0, ge=0)
    what_detected: str
    why_it_matters: str
    supporting_evidence: dict[str, Any] = Field(default_factory=dict)


class AttachmentFindingInput(BaseModel):
    code: str
    severity: Severity = "medium"
    title: str
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class SharedIntelligenceHit(BaseModel):
    indicator_type: str
    value: str
    verification_status: str
    report_count: int = Field(default=1, ge=0)
    confidence_score: float = Field(default=0.0, ge=0.0, le=1.0)


class UnifiedScanRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    message_id: str | None = Field(default=None, max_length=256)
    idempotency_key: str | None = Field(default=None, max_length=128)
    from_address: str = Field(min_length=3, max_length=320)
    reply_to: str | None = Field(default=None, max_length=320)
    subject: str | None = Field(default=None, max_length=500)
    body: str = Field(default="", max_length=500_000)
    html_body: str | None = Field(default=None, max_length=500_000)
    authentication_results: str | list[str] | None = None
    claimed_company: str | None = Field(default=None, max_length=160)
    urls: list[str] = Field(default_factory=list, max_length=100)
    attachment_findings: list[AttachmentFindingInput] = Field(default_factory=list, max_length=100)
    shared_intelligence_hits: list[SharedIntelligenceHit] = Field(default_factory=list, max_length=50)
    check_dns: bool = False
    check_rdap: bool = False
    check_reputation: bool = False


class OpportunityProtectionResponse(BaseModel):
    is_career_related: bool
    detected_career_types: list[str] = Field(default_factory=list)
    classification: str
    protected_opportunity: bool
    guidance: str
    never_auto_action: bool = True


class CampaignDetectionResponse(BaseModel):
    is_repetitive_campaign: bool
    similar_message_count: int = Field(default=1, ge=0)
    domain_message_count: int = Field(default=1, ge=0)
    campaign_note: str


class UnifiedScanResponse(BaseModel):
    scan_id: str
    risk_score: int = Field(ge=0, le=100)
    risk_category: RiskCategory
    confidence_score: float = Field(ge=0.0, le=1.0)
    confidence_note: str
    thresholds: dict[str, str] = Field(
        default_factory=lambda: {
            "0-29": "LOW RISK",
            "30-59": "SUSPICIOUS",
            "60-100": "HIGH RISK",
        }
    )
    signal_scores: list[SignalScore] = Field(default_factory=list)
    important_evidence: list[RiskFinding] = Field(default_factory=list)
    suspicious_phrases: list[str] = Field(default_factory=list)
    sender_verification_status: str
    domain_verification_status: str
    url_findings: list[RiskFinding] = Field(default_factory=list)
    attachment_findings: list[RiskFinding] = Field(default_factory=list)
    recommended_action: str
    opportunity_protection: OpportunityProtectionResponse | None = None
    campaign_detection: CampaignDetectionResponse | None = None
    limitations: list[str] = Field(default_factory=list)
    latency_ms: float = Field(default=0.0, ge=0.0)
    cached: bool = False
    scanned_at: datetime


class ScanExplanationResponse(BaseModel):
    scan_id: str
    risk_score: int = Field(ge=0, le=100)
    risk_category: RiskCategory
    summary: str
    explanations: list[RiskFinding] = Field(default_factory=list)
    recommended_action: str
    opportunity_protection: OpportunityProtectionResponse | None = None
    campaign_detection: CampaignDetectionResponse | None = None
    limitations: list[str] = Field(default_factory=list)


class AsyncScanSubmitResponse(BaseModel):
    scan_id: str
    status: AsyncJobStatus
    idempotency_key: str | None = None
    duplicate_reused: bool = False
    task_id: str | None = None
    message: str


class AsyncScanStatusResponse(BaseModel):
    scan_id: str
    status: AsyncJobStatus
    progress_percent: int = Field(ge=0, le=100)
    current_stage: str
    completed_stages: list[str] = Field(default_factory=list)
    error: str | None = None
    updated_at: datetime


class LatencyStatsResponse(BaseModel):
    count: int = 0
    avg_ms: float = 0.0
    p50_ms: float = 0.0
    p95_ms: float = 0.0
    p99_ms: float = 0.0
