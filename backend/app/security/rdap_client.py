from datetime import datetime, timezone
from typing import Any

import httpx
import structlog

from app.core.config import settings
from app.schemas.security import Finding, RdapIntelligenceResult

logger = structlog.get_logger(__name__)


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _extract_registration_date(payload: dict[str, Any]) -> datetime | None:
    events = payload.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction") or "").lower()
        if action == "registration":
            return _parse_iso_datetime(event.get("eventDate"))
    return None


def _extract_registrar(payload: dict[str, Any]) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == "fn":
                    fn_value = item[3]
                    if isinstance(fn_value, str) and fn_value.strip():
                        return fn_value.strip()
        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip()
    return None


def _build_rdap_findings(
    result: RdapIntelligenceResult,
    *,
    new_domain_days: int,
    very_new_domain_days: int,
) -> list[Finding]:
    findings: list[Finding] = []
    if result.status == "timeout":
        findings.append(
            Finding(
                code="rdap_timeout",
                category="rdap",
                severity="low",
                title="RDAP registration lookup timed out",
                explanation=(
                    f"RDAP lookup for '{result.domain}' timed out. Registration age could not be verified."
                ),
                evidence={"domain": result.domain, "error": result.error},
            )
        )
        return findings

    if result.status in {"error", "not_found", "unavailable"}:
        findings.append(
            Finding(
                code="rdap_unavailable",
                category="rdap",
                severity="low",
                title="Domain registration data unavailable",
                explanation=(
                    f"Registration metadata for '{result.domain}' could not be retrieved via RDAP."
                ),
                evidence={"domain": result.domain, "status": result.status, "error": result.error},
            )
        )
        return findings

    if result.domain_age_days is not None:
        if result.domain_age_days <= very_new_domain_days:
            findings.append(
                Finding(
                    code="domain_very_recently_registered",
                    category="rdap",
                    severity="high",
                    title="Very recently registered domain (risk signal)",
                    explanation=(
                        f"Domain '{result.domain}' was registered approximately {result.domain_age_days} day(s) ago. "
                        "Newly registered domains are frequently used in phishing campaigns, though age alone "
                        "is a risk signal and not automatic proof of fraud."
                    ),
                    evidence={
                        "domain": result.domain,
                        "registered_at": result.registered_at.isoformat() if result.registered_at else None,
                        "domain_age_days": result.domain_age_days,
                        "registrar": result.registrar,
                    },
                )
            )
        elif result.domain_age_days <= new_domain_days:
            findings.append(
                Finding(
                    code="domain_recently_registered",
                    category="rdap",
                    severity="medium",
                    title="Recently registered domain (risk signal)",
                    explanation=(
                        f"Domain '{result.domain}' was registered approximately {result.domain_age_days} day(s) ago. "
                        "Recent registration is a risk signal to weigh alongside other evidence, not automatic proof of fraud."
                    ),
                    evidence={
                        "domain": result.domain,
                        "registered_at": result.registered_at.isoformat() if result.registered_at else None,
                        "domain_age_days": result.domain_age_days,
                        "registrar": result.registrar,
                    },
                )
            )

    return findings


async def lookup_rdap(
    domain: str,
    *,
    timeout: float | None = None,
    base_url: str | None = None,
    new_domain_days: int | None = None,
    very_new_domain_days: int | None = None,
    now: datetime | None = None,
) -> tuple[RdapIntelligenceResult, list[Finding]]:
    effective_timeout = timeout if timeout is not None else settings.security_rdap_timeout
    effective_base_url = (base_url or settings.security_rdap_base_url).rstrip("/")
    effective_new_days = new_domain_days if new_domain_days is not None else settings.security_new_domain_days
    effective_very_new_days = (
        very_new_domain_days if very_new_domain_days is not None else settings.security_very_new_domain_days
    )
    normalized = domain.strip().strip(".").lower()
    url = f"{effective_base_url}/{normalized}"

    try:
        async with httpx.AsyncClient(timeout=effective_timeout, follow_redirects=True) as client:
            response = await client.get(url, headers={"Accept": "application/rdap+json, application/json"})
    except httpx.TimeoutException as exc:
        logger.warning("rdap_lookup_timeout", domain=normalized, timeout=effective_timeout)
        result = RdapIntelligenceResult(
            domain=normalized,
            status="timeout",
            data_availability="unavailable",
            error=str(exc) or f"RDAP request timed out after {effective_timeout:.1f}s",
        )
        return result, _build_rdap_findings(
            result, new_domain_days=effective_new_days, very_new_domain_days=effective_very_new_days
        )
    except httpx.HTTPError as exc:
        logger.warning("rdap_lookup_error", domain=normalized, error=str(exc))
        result = RdapIntelligenceResult(
            domain=normalized,
            status="error",
            data_availability="unavailable",
            error=str(exc),
        )
        return result, _build_rdap_findings(
            result, new_domain_days=effective_new_days, very_new_domain_days=effective_very_new_days
        )

    if response.status_code == 404:
        result = RdapIntelligenceResult(
            domain=normalized,
            status="not_found",
            data_availability="unavailable",
            error="Domain not found in RDAP",
        )
        return result, _build_rdap_findings(
            result, new_domain_days=effective_new_days, very_new_domain_days=effective_very_new_days
        )

    if response.status_code >= 400:
        result = RdapIntelligenceResult(
            domain=normalized,
            status="error",
            data_availability="unavailable",
            error=f"RDAP returned HTTP {response.status_code}",
        )
        return result, _build_rdap_findings(
            result, new_domain_days=effective_new_days, very_new_domain_days=effective_very_new_days
        )

    try:
        payload = response.json()
    except ValueError as exc:
        result = RdapIntelligenceResult(
            domain=normalized,
            status="error",
            data_availability="unavailable",
            error=f"Invalid RDAP JSON response: {exc}",
        )
        return result, _build_rdap_findings(
            result, new_domain_days=effective_new_days, very_new_domain_days=effective_very_new_days
        )

    if not isinstance(payload, dict):
        result = RdapIntelligenceResult(
            domain=normalized,
            status="error",
            data_availability="unavailable",
            error="Unexpected RDAP payload format",
        )
        return result, _build_rdap_findings(
            result, new_domain_days=effective_new_days, very_new_domain_days=effective_very_new_days
        )

    registered_at = _extract_registration_date(payload)
    registrar = _extract_registrar(payload)
    reference_now = now or datetime.now(timezone.utc)
    domain_age_days: int | None = None
    recently_registered: bool | None = None

    if registered_at is not None:
        delta = reference_now - registered_at
        domain_age_days = max(0, delta.days)
        recently_registered = domain_age_days <= effective_new_days

    if registered_at is not None and registrar is not None:
        availability = "full"
    elif registered_at is not None or registrar is not None:
        availability = "partial"
    else:
        availability = "unavailable"

    result = RdapIntelligenceResult(
        domain=normalized,
        status="ok" if availability != "unavailable" else "unavailable",
        registered_at=registered_at,
        domain_age_days=domain_age_days,
        registrar=registrar,
        recently_registered=recently_registered,
        data_availability=availability,
    )
    return result, _build_rdap_findings(
        result, new_domain_days=effective_new_days, very_new_domain_days=effective_very_new_days
    )
