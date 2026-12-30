import asyncio
from typing import Any

import checkdmarc
import structlog

from app.core.config import settings
from app.schemas.security import DnsVerificationResult, Finding

logger = structlog.get_logger(__name__)


def _extract_mx_hosts(mx_data: dict[str, Any] | None) -> list[str]:
    if not isinstance(mx_data, dict):
        return []
    hosts = mx_data.get("hosts") or []
    result: list[str] = []
    for entry in hosts:
        if isinstance(entry, dict):
            host = entry.get("hostname")
            if host:
                result.append(str(host))
        elif isinstance(entry, str):
            result.append(entry)
    return result


def _extract_dmarc_policy(dmarc_data: dict[str, Any] | None) -> str | None:
    if not isinstance(dmarc_data, dict):
        return None
    tags = dmarc_data.get("tags")
    if isinstance(tags, dict):
        p_tag = tags.get("p")
        if isinstance(p_tag, dict) and p_tag.get("value"):
            return str(p_tag["value"]).lower()
        if isinstance(p_tag, str):
            return p_tag.lower()
    return None


def _run_checkdmarc(domain: str, timeout: float) -> dict[str, Any]:
    raw = checkdmarc.check_domains(
        [domain],
        skip_tls=True,
        timeout=min(timeout, 3.0),
    )
    if isinstance(raw, list):
        return raw[0] if raw else {}
    return raw if isinstance(raw, dict) else {}


def _build_dns_findings(result: DnsVerificationResult) -> list[Finding]:
    findings: list[Finding] = []
    if result.status == "timeout":
        findings.append(
            Finding(
                code="dns_check_timeout",
                category="dns",
                severity="low",
                title="DNS configuration check timed out",
                explanation=(
                    f"DNS inspection for '{result.domain}' timed out before all records could be retrieved. "
                    "This is an availability issue, not proof of maliciousness."
                ),
                evidence={"source": "dns_configuration", "domain": result.domain, "error": result.error},
            )
        )
        return findings

    if result.status == "error":
        findings.append(
            Finding(
                code="dns_check_error",
                category="dns",
                severity="low",
                title="DNS configuration check unavailable",
                explanation=f"DNS records for '{result.domain}' could not be retrieved: {result.error}",
                evidence={"source": "dns_configuration", "domain": result.domain, "error": result.error},
            )
        )
        return findings

    if result.spf_valid is False:
        findings.append(
            Finding(
                code="dns_spf_missing_or_invalid",
                category="dns",
                severity="medium",
                title="DNS SPF record missing or invalid",
                explanation=(
                    f"Domain '{result.domain}' does not publish a valid SPF DNS record. "
                    "This reflects DNS configuration posture, separate from per-message Authentication-Results."
                ),
                evidence={
                    "source": "dns_configuration",
                    "domain": result.domain,
                    "spf_record": result.spf_record,
                },
            )
        )

    if result.dmarc_valid is False:
        findings.append(
            Finding(
                code="dns_dmarc_missing_or_invalid",
                category="dns",
                severity="medium",
                title="DNS DMARC record missing or invalid",
                explanation=(
                    f"Domain '{result.domain}' does not publish a valid DMARC DNS record."
                ),
                evidence={
                    "source": "dns_configuration",
                    "domain": result.domain,
                    "dmarc_record": result.dmarc_record,
                },
            )
        )
    elif result.dmarc_policy == "none":
        findings.append(
            Finding(
                code="dns_dmarc_policy_none",
                category="dns",
                severity="low",
                title="DNS DMARC policy is monitoring-only (p=none)",
                explanation=(
                    f"Domain '{result.domain}' publishes a DMARC policy of 'none', which monitors "
                    "but does not quarantine or reject spoofed emails."
                ),
                evidence={
                    "source": "dns_configuration",
                    "domain": result.domain,
                    "dmarc_policy": result.dmarc_policy,
                },
            )
        )

    if not result.mx_records:
        findings.append(
            Finding(
                code="dns_mx_missing",
                category="dns",
                severity="medium",
                title="No MX records found",
                explanation=(
                    f"Domain '{result.domain}' has no published MX records for receiving email."
                ),
                evidence={"source": "dns_configuration", "domain": result.domain},
            )
        )

    if result.issues:
        findings.append(
            Finding(
                code="dns_configuration_issues",
                category="dns",
                severity="low",
                title="DNS configuration warnings detected",
                explanation=(
                    f"checkdmarc reported {len(result.issues)} configuration issue(s) for '{result.domain}'."
                ),
                evidence={
                    "source": "dns_configuration",
                    "domain": result.domain,
                    "issues": result.issues,
                },
            )
        )

    return findings


async def verify_dns(
    domain: str,
    *,
    timeout: float | None = None,
) -> tuple[DnsVerificationResult, list[Finding]]:
    effective_timeout = timeout if timeout is not None else settings.security_dns_timeout
    normalized = domain.strip().strip(".").lower()

    try:
        data = await asyncio.wait_for(
            asyncio.to_thread(_run_checkdmarc, normalized, effective_timeout),
            timeout=effective_timeout,
        )
    except TimeoutError:
        logger.warning("dns_verification_timeout", domain=normalized, timeout=effective_timeout)
        result = DnsVerificationResult(
            domain=normalized,
            status="timeout",
            error=f"DNS check timed out after {effective_timeout:.1f}s",
        )
        return result, _build_dns_findings(result)
    except Exception as exc:
        logger.warning("dns_verification_error", domain=normalized, error=str(exc))
        result = DnsVerificationResult(
            domain=normalized,
            status="error",
            error=str(exc),
        )
        return result, _build_dns_findings(result)

    spf_data = data.get("spf") if isinstance(data.get("spf"), dict) else {}
    dmarc_data = data.get("dmarc") if isinstance(data.get("dmarc"), dict) else {}
    mx_data = data.get("mx") if isinstance(data.get("mx"), dict) else {}

    spf_record = spf_data.get("record")
    spf_valid = spf_data.get("valid")
    dmarc_record = dmarc_data.get("record")
    dmarc_valid = dmarc_data.get("valid")
    dmarc_policy = _extract_dmarc_policy(dmarc_data)
    mx_records = _extract_mx_hosts(mx_data)

    issues: list[str] = []
    for section_name, section in (("spf", spf_data), ("dmarc", dmarc_data), ("mx", mx_data)):
        if section.get("error"):
            issues.append(f"{section_name}: {section['error']}")
        for warn in section.get("warnings") or []:
            issues.append(f"{section_name}: {warn}")

    has_partial_error = any(section.get("error") for section in (spf_data, dmarc_data, mx_data))
    status = "partial" if has_partial_error else "ok"

    result = DnsVerificationResult(
        domain=normalized,
        status=status,
        spf_record=spf_record,
        spf_valid=bool(spf_valid) if spf_valid is not None else None,
        dmarc_record=dmarc_record,
        dmarc_valid=bool(dmarc_valid) if dmarc_valid is not None else None,
        dmarc_policy=dmarc_policy,
        mx_records=mx_records,
        issues=issues,
    )
    return result, _build_dns_findings(result)
