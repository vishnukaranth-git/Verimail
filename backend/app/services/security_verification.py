import asyncio
from email.utils import parseaddr
import re

from fastapi import HTTPException

from app.schemas.security import (
    DnsVerificationResult,
    EmailSecurityAnalysisRequest,
    Finding,
    RdapIntelligenceResult,
    RiskLevel,
    SecurityAnalysisResponse,
    Verdict,
)
from app.security.company_registry import (
    CompanyRegistry,
    default_company_registry,
    extract_domain,
    get_registrable_domain,
    verify_company_domain,
)
from app.security.dns_verifier import verify_dns
from app.security.domain_intelligence import analyze_domain_intelligence
from app.security.email_auth import parse_authentication_results
from app.security.rdap_client import lookup_rdap

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CORE_LIMITATIONS = [
    "Passing SPF, DKIM, or DMARC does NOT prove an email is legitimate; attackers can configure valid authentication on fraudulent or lookalike domains.",
    "Message Authentication-Results reflect mail-server checks for the specific message, whereas DNS verification reflects the domain's published configuration.",
    "Recent domain registration is a risk signal and not automatic proof of fraud.",
]

_SEVERITY_WEIGHTS = {
    "critical": 45,
    "high": 25,
    "medium": 15,
    "low": 5,
    "info": 0,
}


def validate_domain_input(raw: str) -> str:
    extracted = extract_domain(raw)
    if not extracted or "." not in extracted:
        raise HTTPException(
            status_code=422,
            detail="A valid domain name is required.",
        )
    try:
        ascii_domain = extracted.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid domain encoding: {exc}",
        ) from exc

    if len(ascii_domain) > 253:
        raise HTTPException(
            status_code=422,
            detail="Domain name exceeds maximum length of 253 characters.",
        )

    labels = ascii_domain.split(".")
    if len(labels) < 2 or not all(_DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        raise HTTPException(
            status_code=422,
            detail="Invalid domain name syntax.",
        )
    # Return extracted unicode/original lowercased form so homoglyph analysis sees real characters
    return extracted


def _compute_score_and_verdict(
    findings: list[Finding],
    *,
    is_verified_company_domain: bool,
    has_auth_issues: bool,
) -> tuple[int, RiskLevel, Verdict]:
    score = 0
    for finding in findings:
        score += _SEVERITY_WEIGHTS.get(finding.severity, 0)
    score = min(100, score)

    if any(f.severity == "critical" for f in findings) or score >= 75:
        risk_level: RiskLevel = "critical"
    elif score >= 45:
        risk_level = "high"
    elif score >= 20:
        risk_level = "medium"
    else:
        risk_level = "low"

    has_high_or_critical = any(f.severity in {"high", "critical"} for f in findings)
    if has_high_or_critical or score >= 50:
        verdict: Verdict = "high_risk"
    elif score >= 20:
        verdict = "suspicious"
    elif is_verified_company_domain and not has_auth_issues:
        verdict = "verified_company_domain"
    else:
        verdict = "inconclusive"

    return score, risk_level, verdict


def _build_summary(
    target: str,
    verdict: Verdict,
    risk_level: RiskLevel,
    findings: list[Finding],
    *,
    all_auth_passed: bool = False,
) -> str:
    non_info = [f for f in findings if f.severity != "info"]
    if verdict == "high_risk":
        base = f"High risk indicators detected for '{target}' ({len(non_info)} issue(s), risk level: {risk_level})."
    elif verdict == "suspicious":
        base = f"Suspicious signals detected for '{target}' ({len(non_info)} issue(s), risk level: {risk_level}). Verify independently."
    elif verdict == "verified_company_domain":
        base = f"'{target}' matches a verified company domain with no high-risk signals detected."
    else:
        base = f"Analysis for '{target}' is inconclusive. No verified company match was confirmed; exercise caution."

    if all_auth_passed and verdict in {"high_risk", "suspicious", "inconclusive"}:
        base += " Note: passing SPF/DKIM/DMARC does not guarantee this sender is legitimate."
    return base


async def _run_external_checks(
    registrable_domain: str,
    *,
    check_dns: bool,
    check_rdap: bool,
) -> tuple[DnsVerificationResult | None, RdapIntelligenceResult | None, list[Finding]]:
    tasks = []
    labels = []
    if check_dns:
        tasks.append(verify_dns(registrable_domain))
        labels.append("dns")
    if check_rdap:
        tasks.append(lookup_rdap(registrable_domain))
        labels.append("rdap")

    if not tasks:
        return None, None, []

    results = await asyncio.gather(*tasks, return_exceptions=True)
    dns_result: DnsVerificationResult | None = None
    rdap_result: RdapIntelligenceResult | None = None
    findings: list[Finding] = []

    for label, outcome in zip(labels, results):
        if isinstance(outcome, Exception):
            if label == "dns":
                dns_result = DnsVerificationResult(domain=registrable_domain, status="error", error=str(outcome))
                findings.append(
                    Finding(
                        code="dns_check_error",
                        category="dns",
                        severity="low",
                        title="DNS configuration check failed",
                        explanation=f"Unexpected error during DNS check: {outcome}",
                        evidence={"source": "dns_configuration", "domain": registrable_domain},
                    )
                )
            else:
                rdap_result = RdapIntelligenceResult(
                    domain=registrable_domain,
                    status="error",
                    data_availability="unavailable",
                    error=str(outcome),
                )
                findings.append(
                    Finding(
                        code="rdap_unavailable",
                        category="rdap",
                        severity="low",
                        title="RDAP lookup failed",
                        explanation=f"Unexpected error during RDAP check: {outcome}",
                        evidence={"domain": registrable_domain},
                    )
                )
            continue

        res, sub_findings = outcome
        findings.extend(sub_findings)
        if label == "dns":
            dns_result = res  # type: ignore[assignment]
        else:
            rdap_result = res  # type: ignore[assignment]

    return dns_result, rdap_result, findings


async def analyze_domain(
    raw_domain: str,
    *,
    claimed_company: str | None = None,
    check_dns: bool = True,
    check_rdap: bool = True,
    registry: CompanyRegistry | None = None,
) -> SecurityAnalysisResponse:
    validated_domain = validate_domain_input(raw_domain)
    findings: list[Finding] = []

    domain_intel, domain_findings = analyze_domain_intelligence(validated_domain, registry=registry)
    findings.extend(domain_findings)

    company_ver, company_findings = verify_company_domain(
        domain_intel.punycode_domain,
        claimed_company=claimed_company,
        registry=registry,
    )
    findings.extend(company_findings)

    lookup_target = domain_intel.registrable_domain or get_registrable_domain(domain_intel.punycode_domain)
    dns_res, rdap_res, ext_findings = await _run_external_checks(
        lookup_target,
        check_dns=check_dns,
        check_rdap=check_rdap,
    )
    findings.extend(ext_findings)

    score, risk_level, verdict = _compute_score_and_verdict(
        findings,
        is_verified_company_domain=company_ver.is_verified_domain,
        has_auth_issues=False,
    )
    summary = _build_summary(domain_intel.unicode_domain, verdict, risk_level, findings)

    return SecurityAnalysisResponse(
        target=domain_intel.unicode_domain,
        risk_level=risk_level,
        risk_score=score,
        verdict=verdict,
        summary=summary,
        findings=findings,
        domain_intelligence=domain_intel,
        dns_verification=dns_res,
        rdap_intelligence=rdap_res,
        company_verification=company_ver,
        limitations=list(_CORE_LIMITATIONS),
    )


async def analyze_email_security(
    request: EmailSecurityAnalysisRequest,
    *,
    registry: CompanyRegistry | None = None,
) -> SecurityAnalysisResponse:
    reg = registry or default_company_registry
    display_name, parsed_addr = parseaddr(request.from_address)
    sender_domain_raw = extract_domain(parsed_addr or request.from_address)
    if not sender_domain_raw:
        raise HTTPException(
            status_code=422,
            detail="Could not extract a valid sender domain from from_address.",
        )
    validated_domain = validate_domain_input(sender_domain_raw)

    findings: list[Finding] = []

    # 1. Message authentication results (distinct from DNS checks)
    auth_res, auth_findings = parse_authentication_results(
        request.from_address,
        request.authentication_results,
    )
    findings.extend(auth_findings)

    # Check Reply-To mismatch if provided
    if request.reply_to:
        reply_domain = extract_domain(request.reply_to)
        if reply_domain:
            sender_reg = get_registrable_domain(validated_domain.encode("idna").decode("ascii").lower())
            reply_reg = get_registrable_domain(reply_domain)
            if sender_reg and reply_reg and sender_reg != reply_reg:
                findings.append(
                    Finding(
                        code="reply_to_domain_mismatch",
                        category="email_auth",
                        severity="high",
                        title="Reply-To domain differs from sender domain",
                        explanation=(
                            f"The From domain is '{validated_domain}' but replies are directed to '{reply_domain}'."
                        ),
                        evidence={"from_domain": validated_domain, "reply_to_domain": reply_domain},
                    )
                )

    # 2. Domain intelligence
    domain_intel, domain_findings = analyze_domain_intelligence(validated_domain, registry=reg)
    findings.extend(domain_findings)

    # 3. Company verification
    company_ver, company_findings = verify_company_domain(
        domain_intel.punycode_domain,
        claimed_company=request.claimed_company,
        display_name=display_name or None,
        subject=request.subject,
        registry=reg,
    )
    findings.extend(company_findings)

    # 4. External DNS (checkdmarc) and RDAP checks
    lookup_target = domain_intel.registrable_domain or get_registrable_domain(domain_intel.punycode_domain)
    dns_res, rdap_res, ext_findings = await _run_external_checks(
        lookup_target,
        check_dns=request.check_dns,
        check_rdap=request.check_rdap,
    )
    findings.extend(ext_findings)

    all_auth_passed = (
        auth_res.header_present
        and auth_res.spf.status == "pass"
        and auth_res.dkim.status == "pass"
        and auth_res.dmarc.status == "pass"
    )
    has_auth_issues = any(
        f.category == "email_auth" and f.severity in {"medium", "high", "critical"} for f in findings
    )

    score, risk_level, verdict = _compute_score_and_verdict(
        findings,
        is_verified_company_domain=company_ver.is_verified_domain,
        has_auth_issues=has_auth_issues,
    )
    summary = _build_summary(
        auth_res.from_address or validated_domain,
        verdict,
        risk_level,
        findings,
        all_auth_passed=all_auth_passed,
    )

    return SecurityAnalysisResponse(
        target=auth_res.from_address or validated_domain,
        risk_level=risk_level,
        risk_score=score,
        verdict=verdict,
        summary=summary,
        findings=findings,
        authentication=auth_res,
        domain_intelligence=domain_intel,
        dns_verification=dns_res,
        rdap_intelligence=rdap_res,
        company_verification=company_ver,
        limitations=list(_CORE_LIMITATIONS),
    )
