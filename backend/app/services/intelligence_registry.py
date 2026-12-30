from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.models.intelligence import (
    IndicatorEvidence,
    ScamIndicator,
    ScamReport,
    UserReport,
    VerifiedCompany,
    VerifiedCompanyDomain,
)
from app.schemas.intelligence import (
    AdminReviewRequest,
    AdminReviewResponse,
    DomainIntelligenceRegistryResponse,
    EvidenceResponse,
    IndicatorPublicResponse,
    IntelligenceStatisticsResponse,
    ReportCreateRequest,
    ReportSubmitResponse,
)

# Forbidden keys in evidence metadata to avoid accidentally persisting victim email bodies/PII
_FORBIDDEN_METADATA_KEYS = {"raw_email", "email_body", "full_body", "body", "html_body", "password", "otp", "token", "secret"}


def _hash_value(raw: str, *, salted: bool = False) -> str:
    payload = raw.encode("utf-8")
    if salted:
        secret = settings.secret_key.get_secret_value().encode("utf-8")
        return hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


def normalize_indicator_value(indicator_type: str, raw_value: str) -> str:
    cleaned = raw_value.strip()
    if not cleaned:
        raise HTTPException(status_code=422, detail="Indicator value cannot be empty.")

    if indicator_type == "email":
        norm = cleaned.lower()
        if "@" not in norm or "." not in norm.split("@", 1)[-1]:
            raise HTTPException(status_code=422, detail="Invalid email address indicator.")
        return norm

    if indicator_type in {"domain", "impersonation_domain"}:
        candidate = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE)
        candidate = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        candidate = candidate.strip().strip(".").lower()
        if "." not in candidate:
            raise HTTPException(status_code=422, detail="Invalid domain indicator.")
        try:
            return candidate.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid domain encoding: {exc}") from exc

    if indicator_type == "phone":
        has_plus = cleaned.startswith("+")
        digits = re.sub(r"\D", "", cleaned)
        if not (7 <= len(digits) <= 15):
            raise HTTPException(status_code=422, detail="Phone number indicator must contain 7-15 digits.")
        return f"+{digits}" if has_plus else digits

    if indicator_type == "upi_id":
        norm = cleaned.lower()
        if "@" not in norm:
            raise HTTPException(status_code=422, detail="UPI ID indicator must contain '@'.")
        return norm

    if indicator_type == "url":
        candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise HTTPException(status_code=422, detail="Invalid URL indicator.")
        host = parsed.hostname.lower()
        port_part = f":{parsed.port}" if parsed.port and parsed.port not in {80, 443} else ""
        path = parsed.path.rstrip("/") or ""
        query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
        return urlunparse((parsed.scheme.lower(), f"{host}{port_part}", path, "", query, ""))

    # recruiter_identity
    return re.sub(r"\s+", " ", cleaned.casefold())


def _sanitize_metadata(metadata: dict) -> dict:
    return {
        str(k): v
        for k, v in metadata.items()
        if str(k).lower() not in _FORBIDDEN_METADATA_KEYS
    }


def _recalculate_indicator_state(
    indicator: ScamIndicator,
    *,
    verified_count: int,
    pending_count: int,
    appealed_count: int,
    rejected_count: int,
    overturned_count: int,
) -> tuple[str, float]:
    """Never mark an identifier confirmed_fraud from a single unverified report."""
    effective_reports = verified_count + pending_count + appealed_count
    confidence = 0.0
    if verified_count > 0:
        confidence = min(1.0, 0.65 + (0.12 * verified_count) + (0.04 * indicator.unique_reporter_count))
    elif pending_count > 0:
        # Unverified reports stay low-to-moderate until corroborated or admin-reviewed
        confidence = min(0.60, 0.18 + (0.10 * max(0, indicator.unique_reporter_count - 1)))

    if overturned_count > 0 and verified_count == 0:
        return "cleared", round(min(confidence, 0.1), 3)
    if appealed_count > 0:
        return "disputed", round(confidence, 3)
    if verified_count >= 1:
        return "confirmed_fraud", round(confidence, 3)
    if pending_count >= 3 and indicator.unique_reporter_count >= 3:
        return "suspicious", round(confidence, 3)
    if pending_count >= 1:
        return "unverified", round(confidence, 3)
    if rejected_count > 0 and effective_reports == 0:
        return "cleared", 0.0
    return "unverified", 0.0


async def _refresh_indicator_metrics(session: AsyncSession, indicator: ScamIndicator) -> None:
    rows = (
        await session.execute(
            select(ScamReport.status, func.count(ScamReport.id))
            .where(ScamReport.indicator_id == indicator.id)
            .group_by(ScamReport.status)
        )
    ).all()
    counts = {status: int(cnt) for status, cnt in rows}
    verified_count = counts.get("verified", 0) + counts.get("upheld", 0)
    pending_count = counts.get("pending", 0)
    appealed_count = counts.get("appealed", 0)
    rejected_count = counts.get("rejected", 0)
    overturned_count = counts.get("overturned", 0)

    unique_reporters = (
        await session.execute(
            select(func.count(func.distinct(ScamReport.reporter_key_hash))).where(
                ScamReport.indicator_id == indicator.id
            )
        )
    ).scalar_one()

    total_reports = sum(counts.values())
    indicator.report_count = total_reports
    indicator.unique_reporter_count = int(unique_reporters or 0)
    status_val, confidence = _recalculate_indicator_state(
        indicator,
        verified_count=verified_count,
        pending_count=pending_count,
        appealed_count=appealed_count,
        rejected_count=rejected_count,
        overturned_count=overturned_count,
    )
    indicator.verification_status = status_val
    indicator.confidence_score = confidence


def _to_public_response(indicator: ScamIndicator) -> IndicatorPublicResponse:
    evidence_items = [
        EvidenceResponse(
            id=ev.id,
            evidence_type=ev.evidence_type,
            evidence_code=ev.evidence_code,
            severity=ev.severity,
            summary=ev.summary,
            created_at=ev.created_at,
        )
        for ev in (indicator.evidence or [])
    ]
    return IndicatorPublicResponse(
        id=indicator.id,
        indicator_type=indicator.indicator_type,
        normalized_value=indicator.normalized_value,
        display_value=indicator.display_value,
        first_seen_at=indicator.first_seen_at,
        last_seen_at=indicator.last_seen_at,
        report_count=indicator.report_count,
        unique_reporter_count=indicator.unique_reporter_count,
        confidence_score=indicator.confidence_score,
        verification_status=indicator.verification_status,
        risk_summary=indicator.risk_summary,
        evidence=evidence_items,
    )


async def submit_report(session: AsyncSession, payload: ReportCreateRequest) -> ReportSubmitResponse:
    if not payload.consent_given:
        raise HTTPException(
            status_code=422,
            detail="Explicit user consent (consent_given=true) is required to submit a shared report.",
        )

    normalized = normalize_indicator_value(payload.indicator_type, payload.value)
    value_hash = _hash_value(normalized)
    reporter_hash = _hash_value(payload.reporter_id, salted=True)
    now = datetime.now(timezone.utc)

    # Rate limit check per hashed reporter over rolling 1-hour window
    window_start = now - timedelta(hours=1)
    recent_count = (
        await session.execute(
            select(func.count(ScamReport.id)).where(
                ScamReport.reporter_key_hash == reporter_hash,
                ScamReport.created_at >= window_start,
            )
        )
    ).scalar_one()
    if int(recent_count or 0) >= settings.report_rate_limit_per_hour:
        raise HTTPException(
            status_code=429,
            detail=f"Report rate limit exceeded ({settings.report_rate_limit_per_hour} reports per hour).",
        )

    # Find or create deduplicated indicator
    indicator = (
        await session.execute(
            select(ScamIndicator).where(
                ScamIndicator.indicator_type == payload.indicator_type,
                ScamIndicator.value_hash == value_hash,
            )
        )
    ).scalar_one_or_none()

    if indicator is None:
        indicator = ScamIndicator(
            indicator_type=payload.indicator_type,
            normalized_value=normalized,
            display_value=payload.value[:1024],
            value_hash=value_hash,
            first_seen_at=now,
            last_seen_at=now,
            report_count=0,
            unique_reporter_count=0,
            confidence_score=0.0,
            verification_status="unverified",
            risk_summary=payload.reason_summary[:500],
        )
        session.add(indicator)
        await session.flush()
    else:
        indicator.last_seen_at = now

    dedup_fp = _hash_value(f"{reporter_hash}:{indicator.id}")
    existing_dup = (
        await session.execute(select(ScamReport.id).where(ScamReport.dedup_fingerprint == dedup_fp))
    ).scalar_one_or_none()
    if existing_dup is not None:
        raise HTTPException(
            status_code=409,
            detail="A duplicate report for this indicator has already been submitted by this reporter.",
        )

    report = ScamReport(
        indicator_id=indicator.id,
        reporter_key_hash=reporter_hash,
        category=payload.category,
        status="pending",
        consent_given=True,
        reason_summary=payload.reason_summary,
        claimed_company=payload.claimed_company,
        dedup_fingerprint=dedup_fp,
    )
    session.add(report)
    await session.flush()

    user_report = UserReport(
        user_id_hash=reporter_hash,
        report_id=report.id,
        consent_timestamp=now,
        consent_version=payload.consent_version,
        submission_channel=payload.submission_channel,
    )
    session.add(user_report)

    for ev in payload.evidence:
        session.add(
            IndicatorEvidence(
                indicator_id=indicator.id,
                report_id=report.id,
                evidence_type=ev.evidence_type,
                evidence_code=ev.evidence_code,
                severity=ev.severity,
                summary=ev.summary,
                metadata_json=_sanitize_metadata(ev.metadata),
            )
        )

    try:
        await session.flush()
        await _refresh_indicator_metrics(session, indicator)
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(status_code=409, detail="Duplicate report conflict.") from exc

    return ReportSubmitResponse(
        report_id=report.id,
        indicator_id=indicator.id,
        indicator_type=indicator.indicator_type,
        normalized_value=indicator.normalized_value,
        report_status=report.status,
        verification_status=indicator.verification_status,
        confidence_score=indicator.confidence_score,
        report_count=indicator.report_count,
        message=(
            "Report recorded for review. Unverified reports do not automatically classify "
            "an identifier as confirmed fraud."
        ),
    )


async def check_intelligence(
    session: AsyncSession,
    *,
    email: str | None = None,
    domain: str | None = None,
    phone: str | None = None,
    upi_id: str | None = None,
    url: str | None = None,
    q: str | None = None,
    indicator_type: str | None = None,
) -> list[IndicatorPublicResponse]:
    lookups: list[tuple[str, str]] = []
    if email:
        lookups.append(("email", normalize_indicator_value("email", email)))
    if domain:
        norm_dom = normalize_indicator_value("domain", domain)
        lookups.append(("domain", norm_dom))
        lookups.append(("impersonation_domain", norm_dom))
    if phone:
        lookups.append(("phone", normalize_indicator_value("phone", phone)))
    if upi_id:
        lookups.append(("upi_id", normalize_indicator_value("upi_id", upi_id)))
    if url:
        lookups.append(("url", normalize_indicator_value("url", url)))

    found: dict[str, ScamIndicator] = {}
    for ind_type, norm_val in lookups:
        val_hash = _hash_value(norm_val)
        stmt = (
            select(ScamIndicator)
            .options(selectinload(ScamIndicator.evidence))
            .where(ScamIndicator.indicator_type == ind_type, ScamIndicator.value_hash == val_hash)
        )
        rows = (await session.execute(stmt)).scalars().all()
        for row in rows:
            found[row.id] = row

    if q and q.strip():
        needle = f"%{q.strip().lower()}%"
        stmt = select(ScamIndicator).options(selectinload(ScamIndicator.evidence)).where(
            func.lower(ScamIndicator.normalized_value).like(needle)
        )
        if indicator_type:
            stmt = stmt.where(ScamIndicator.indicator_type == indicator_type)
        stmt = stmt.limit(25)
        for row in (await session.execute(stmt)).scalars().all():
            found[row.id] = row

    return [_to_public_response(ind) for ind in found.values()]


async def get_domain_intelligence(session: AsyncSession, domain: str) -> DomainIntelligenceRegistryResponse:
    normalized = normalize_indicator_value("domain", domain)

    verified_row = (
        await session.execute(
            select(VerifiedCompanyDomain, VerifiedCompany)
            .join(VerifiedCompany, VerifiedCompanyDomain.company_id == VerifiedCompany.id)
            .where(VerifiedCompanyDomain.domain == normalized)
        )
    ).first()
    is_verified = verified_row is not None
    verified_name = verified_row[1].name if verified_row is not None else None

    val_hash = _hash_value(normalized)
    direct_rows = (
        await session.execute(
            select(ScamIndicator)
            .options(selectinload(ScamIndicator.evidence))
            .where(
                ScamIndicator.indicator_type.in_(["domain", "impersonation_domain"]),
                ScamIndicator.value_hash == val_hash,
            )
        )
    ).scalars().all()

    related_email_count = (
        await session.execute(
            select(func.count(ScamIndicator.id)).where(
                ScamIndicator.indicator_type == "email",
                ScamIndicator.normalized_value.like(f"%@{normalized}"),
            )
        )
    ).scalar_one()

    related_url_count = (
        await session.execute(
            select(func.count(ScamIndicator.id)).where(
                ScamIndicator.indicator_type == "url",
                ScamIndicator.normalized_value.like(f"%://{normalized}%"),
            )
        )
    ).scalar_one()

    return DomainIntelligenceRegistryResponse(
        domain=normalized,
        is_verified_company_domain=is_verified,
        verified_company_name=verified_name,
        indicators=[_to_public_response(ind) for ind in direct_rows],
        related_email_count=int(related_email_count or 0),
        related_url_count=int(related_url_count or 0),
    )


async def get_intelligence_statistics(session: AsyncSession) -> IntelligenceStatisticsResponse:
    total_indicators = int((await session.execute(select(func.count(ScamIndicator.id)))).scalar_one() or 0)
    total_reports = int((await session.execute(select(func.count(ScamReport.id)))).scalar_one() or 0)
    total_companies = int((await session.execute(select(func.count(VerifiedCompany.id)))).scalar_one() or 0)
    total_domains = int((await session.execute(select(func.count(VerifiedCompanyDomain.id)))).scalar_one() or 0)

    report_status_rows = (
        await session.execute(select(ScamReport.status, func.count(ScamReport.id)).group_by(ScamReport.status))
    ).all()
    rep_counts = {s: int(c) for s, c in report_status_rows}

    ind_type_rows = (
        await session.execute(
            select(ScamIndicator.indicator_type, func.count(ScamIndicator.id)).group_by(ScamIndicator.indicator_type)
        )
    ).all()
    ind_status_rows = (
        await session.execute(
            select(ScamIndicator.verification_status, func.count(ScamIndicator.id)).group_by(
                ScamIndicator.verification_status
            )
        )
    ).all()

    return IntelligenceStatisticsResponse(
        total_indicators=total_indicators,
        total_reports=total_reports,
        pending_reports=rep_counts.get("pending", 0),
        verified_reports=rep_counts.get("verified", 0) + rep_counts.get("upheld", 0),
        rejected_reports=rep_counts.get("rejected", 0) + rep_counts.get("overturned", 0),
        appealed_reports=rep_counts.get("appealed", 0),
        total_verified_companies=total_companies,
        total_verified_domains=total_domains,
        indicators_by_type={k: int(v) for k, v in ind_type_rows},
        indicators_by_status={k: int(v) for k, v in ind_status_rows},
    )


_ACTION_TO_STATUS = {
    "verify": "verified",
    "reject": "rejected",
    "appeal": "appealed",
    "uphold": "upheld",
    "overturn": "overturned",
}


async def review_report(
    session: AsyncSession,
    report_id: str,
    payload: AdminReviewRequest,
) -> AdminReviewResponse:
    report = (
        await session.execute(select(ScamReport).where(ScamReport.id == report_id))
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' was not found.")

    indicator = (
        await session.execute(select(ScamIndicator).where(ScamIndicator.id == report.indicator_id))
    ).scalar_one()

    now = datetime.now(timezone.utc)
    report.status = _ACTION_TO_STATUS[payload.action]
    report.reviewed_by = payload.reviewed_by
    report.review_notes = payload.review_notes
    report.reviewed_at = now
    if payload.action == "appeal" and payload.appeal_reason:
        report.appeal_reason = payload.appeal_reason

    session.add(
        IndicatorEvidence(
            indicator_id=indicator.id,
            report_id=report.id,
            evidence_type="admin_note",
            evidence_code=f"admin_{payload.action}",
            severity="info",
            summary=f"Admin action '{payload.action}': {payload.review_notes}",
            metadata_json={"reviewed_by": payload.reviewed_by, "action": payload.action},
        )
    )

    await session.flush()
    await _refresh_indicator_metrics(session, indicator)
    await session.commit()

    return AdminReviewResponse(
        report_id=report.id,
        indicator_id=indicator.id,
        report_status=report.status,
        verification_status=indicator.verification_status,
        confidence_score=indicator.confidence_score,
        reviewed_by=payload.reviewed_by,
        reviewed_at=now,
        message=f"Report updated with action '{payload.action}'.",
    )
