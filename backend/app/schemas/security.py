from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
RiskLevel = Literal["low", "medium", "high", "critical"]
AuthStatus = Literal["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "missing"]
Verdict = Literal["verified_company_domain", "suspicious", "high_risk", "inconclusive"]


class Finding(BaseModel):
    code: str
    category: Literal["email_auth", "domain_intelligence", "dns", "rdap", "company_verification"]
    severity: Severity
    title: str
    explanation: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class AuthMethodResult(BaseModel):
    method: Literal["spf", "dkim", "dmarc"]
    status: AuthStatus = "missing"
    domain: str | None = None
    selector: str | None = None
    aligned: bool | None = None
    raw_details: str | None = None


class EmailAuthenticationResult(BaseModel):
    source: Literal["authentication_results_header"] = "authentication_results_header"
    header_present: bool
    raw_header: str | None = None
    from_address: str | None = None
    from_domain: str | None = None
    spf: AuthMethodResult
    dkim: AuthMethodResult
    dmarc: AuthMethodResult
    spf_aligned: bool | None = None
    dkim_aligned: bool | None = None
    dmarc_aligned: bool | None = None
    note: str = (
        "These results reflect the receiving mail server's Authentication-Results header for this specific "
        "message, not DNS configuration checks. Passing SPF, DKIM, or DMARC does not prove a message is legitimate "
        "because attackers can configure valid authentication on fraudulent domains."
    )


class LookalikeMatch(BaseModel):
    target_company: str
    target_domain: str
    similarity: float = Field(ge=0.0, le=1.0)
    levenshtein_distance: int = Field(ge=0)
    techniques: list[str] = Field(default_factory=list)
    normalized_sender_domain: str


class DomainIntelligenceResult(BaseModel):
    raw_domain: str
    normalized_domain: str
    unicode_domain: str
    punycode_domain: str
    registrable_domain: str
    subdomains: list[str] = Field(default_factory=list)
    is_idn: bool = False
    has_mixed_scripts: bool = False
    homoglyphs_detected: list[str] = Field(default_factory=list)
    suspicious_affixes: list[str] = Field(default_factory=list)
    unusual_structures: list[str] = Field(default_factory=list)
    lookalike_matches: list[LookalikeMatch] = Field(default_factory=list)
    highest_similarity: float = Field(default=0.0, ge=0.0, le=1.0)


class DnsVerificationResult(BaseModel):
    source: Literal["dns_configuration"] = "dns_configuration"
    domain: str
    status: Literal["ok", "partial", "timeout", "error"]
    spf_record: str | None = None
    spf_valid: bool | None = None
    dmarc_record: str | None = None
    dmarc_valid: bool | None = None
    dmarc_policy: str | None = None
    mx_records: list[str] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    error: str | None = None
    note: str = (
        "DNS verification inspects the domain's published SPF, DMARC, and MX configuration. "
        "It is distinct from message-level Authentication-Results headers."
    )


class RdapIntelligenceResult(BaseModel):
    domain: str
    status: Literal["ok", "not_found", "timeout", "error", "unavailable"]
    registered_at: datetime | None = None
    domain_age_days: int | None = Field(default=None, ge=0)
    registrar: str | None = None
    recently_registered: bool | None = None
    data_availability: Literal["full", "partial", "unavailable"] = "unavailable"
    error: str | None = None
    note: str = (
        "Recent domain registration is treated as a risk signal, not automatic proof of fraud."
    )


class CompanyVerificationResult(BaseModel):
    claimed_company: str | None = None
    sender_domain: str
    is_verified_domain: bool = False
    matched_company: str | None = None
    matched_official_domains: list[str] = Field(default_factory=list)
    mismatch_detected: bool = False
    explanation: str


class EmailSecurityAnalysisRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    from_address: str = Field(min_length=3, max_length=320)
    authentication_results: str | list[str] | None = None
    claimed_company: str | None = Field(default=None, max_length=120)
    subject: str | None = Field(default=None, max_length=500)
    reply_to: str | None = Field(default=None, max_length=320)
    check_dns: bool = True
    check_rdap: bool = True


class DomainCheckRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    domain: str = Field(min_length=1, max_length=255)
    claimed_company: str | None = Field(default=None, max_length=120)
    check_dns: bool = True
    check_rdap: bool = True


class SecurityAnalysisResponse(BaseModel):
    target: str
    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100)
    verdict: Verdict
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    authentication: EmailAuthenticationResult | None = None
    domain_intelligence: DomainIntelligenceResult | None = None
    dns_verification: DnsVerificationResult | None = None
    rdap_intelligence: RdapIntelligenceResult | None = None
    company_verification: CompanyVerificationResult | None = None
    limitations: list[str] = Field(default_factory=list)
