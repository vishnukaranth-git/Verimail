import hashlib
import hmac

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.intelligence import ScanHistory
from app.schemas.gmail import EmailPreview
from app.schemas.unified_scan import SharedIntelligenceHit, UnifiedScanRequest, UnifiedScanResponse
from app.security.company_registry import extract_domain
from app.services.intelligence_registry import check_intelligence
from app.services.unified_risk import run_unified_scan


def _hash_value(raw: str, *, salted: bool = False) -> str:
    payload = raw.encode("utf-8")
    if salted:
        secret = settings.secret_key.get_secret_value().encode("utf-8")
        return hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hashlib.sha256(payload).hexdigest()


async def scan_gmail_message_unified(
    preview: EmailPreview,
    *,
    user_id: str,
    session: AsyncSession | None = None,
    claimed_company: str | None = None,
    check_dns: bool = False,
    check_rdap: bool = False,
    check_reputation: bool = False,
) -> UnifiedScanResponse:
    """Connect Gmail EmailPreview -> shared intelligence -> unified risk scoring -> ScanHistory."""
    sender_email = preview.sender or ""
    sender_domain = preview.sender_domain or extract_domain(sender_email)

    shared_hits: list[SharedIntelligenceHit] = []
    if session is not None and (sender_email or sender_domain):
        try:
            matched = await check_intelligence(
                session,
                email=sender_email if "@" in sender_email else None,
                domain=sender_domain,
            )
            for ind in matched:
                shared_hits.append(
                    SharedIntelligenceHit(
                        indicator_type=ind.indicator_type,
                        value=ind.normalized_value,
                        verification_status=ind.verification_status,
                        report_count=ind.report_count,
                        confidence_score=ind.confidence_score,
                    )
                )
        except Exception:
            # Do not fail the email scan if the optional intelligence lookup encounters a transient DB issue
            shared_hits = []

    req = UnifiedScanRequest(
        message_id=preview.message_id,
        from_address=sender_email or "unknown@unknown.invalid",
        reply_to=preview.reply_to,
        subject=preview.subject,
        body=preview.body or "",
        authentication_results=preview.authentication.authentication_results,
        claimed_company=claimed_company,
        urls=preview.urls or [],
        shared_intelligence_hits=shared_hits,
        check_dns=check_dns,
        check_rdap=check_rdap,
        check_reputation=check_reputation,
    )

    result = await run_unified_scan(req)

    # Persist privacy-safe ScanHistory row (hashes & aggregate scores only; never full email body)
    if session is not None:
        try:
            history_row = ScanHistory(
                user_id_hash=_hash_value(user_id, salted=True),
                scan_type="email",
                target_hash=_hash_value(preview.message_id, salted=True),
                risk_level=result.risk_category,
                risk_score=result.risk_score,
                indicator_count=len(result.important_evidence),
            )
            session.add(history_row)
            await session.commit()
        except Exception:
            await session.rollback()

    return result
