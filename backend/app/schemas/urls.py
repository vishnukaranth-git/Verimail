from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
RiskLevel = Literal["low", "medium", "high", "critical"]
ReputationStatus = Literal["disabled", "clean", "suspicious", "malicious", "error", "timeout"]


class UrlFinding(BaseModel):
    code: str
    category: Literal[
        "shortener",
        "domain_intelligence",
        "ip_url",
        "path_query",
        "insecure_http",
        "company_verification",
        "page_intent",
        "redirect_risk",
        "malformed_url",
        "dangerous_scheme",
        "ssrf_guard",
        "reputation",
    ]
    severity: Severity
    title: str
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class ReputationResult(BaseModel):
    provider: str
    status: ReputationStatus
    score: int | None = Field(default=None, ge=0, le=100)
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)


class UrlAnalysisItem(BaseModel):
    url: str
    normalized_url: str | None = None
    scheme: str | None = None
    detected_domain: str | None = None
    registrable_domain: str | None = None
    path: str = ""
    query_params: list[str] = Field(default_factory=list)
    is_malformed: bool = False
    is_shortener: bool = False
    is_ip_based: bool = False
    is_http: bool = False
    verified_company_match: str | None = None
    company_mismatch: bool = False
    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100)
    risk_indicators: list[str] = Field(default_factory=list)
    findings: list[UrlFinding] = Field(default_factory=list)
    reputation_checks: list[ReputationResult] = Field(default_factory=list)


class UrlAnalyzeRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    urls: list[str] = Field(default_factory=list, max_length=100)
    html_content: str | None = Field(default=None, max_length=250_000)
    text_content: str | None = Field(default=None, max_length=250_000)
    claimed_company: str | None = Field(default=None, max_length=120)
    sender_domain: str | None = Field(default=None, max_length=255)
    check_reputation: bool = False


class UrlScanResponse(BaseModel):
    scan_id: str
    total_urls: int = Field(ge=0)
    highest_risk_level: RiskLevel
    highest_risk_score: int = Field(ge=0, le=100)
    summary: str
    results: list[UrlAnalysisItem] = Field(default_factory=list)
    scanned_at: datetime
    safety_notice: str = (
        "URLs are inspected statically without opening, fetching, or executing target pages "
        "and without submitting credentials. Optional reputation checks query third-party "
        "providers only with strict timeouts and never expose API keys."
    )
