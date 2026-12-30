import asyncio

from app.schemas.unified_scan import UnifiedScanRequest
from app.services.opportunity_protection import campaign_tracker, detect_subject_content_mismatch
from app.services.scan_cache import domain_cache
from app.services.unified_risk import run_unified_scan


def test_srm_upskill_style_subject_content_mismatch() -> None:
    domain_cache.clear()
    campaign_tracker.clear()

    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Upskill Mentors <info@upskillmentors.com>",
                subject="Your application has been approved.",
                body=(
                    "Advance your career with our Online BCA degree programme! "
                    "Limited seats available for the upcoming batch starting soon. "
                    "Enroll now or talk to our counselor to download brochure. "
                    "No-cost EMI options and scholarship available. Click unsubscribe anytime."
                ),
                authentication_results=None,
            ),
            use_cache=False,
        )
    )
    assert resp.risk_score >= 30
    assert resp.risk_category == "SUSPICIOUS"  # Misleading promo, NOT 2/100 and NOT automatic HIGH RISK fraud
    assert resp.opportunity_protection is not None
    assert resp.opportunity_protection.classification == "potentially_misleading_promotional_email"
    assert resp.opportunity_protection.protected_opportunity is False
    codes = {f.code for f in resp.important_evidence}
    assert "subject_content_mismatch" in codes
    assert "not automatic proof of fraud" in resp.opportunity_protection.guidance.lower() or "does not prove fraud" in resp.opportunity_protection.guidance.lower()


def test_repeated_promotional_emails_from_same_sender() -> None:
    domain_cache.clear()
    campaign_tracker.clear()

    last = None
    for _ in range(3):
        last = asyncio.run(
            run_unified_scan(
                UnifiedScanRequest(
                    from_address="Edu Promo <info@some-edtech.net>",
                    subject="Your application has been approved.",
                    body="Join our Online MBA degree programme today. Enroll now, limited seats!",
                ),
                use_cache=False,
            )
        )
    assert last is not None
    assert last.campaign_detection is not None
    assert last.campaign_detection.is_repetitive_campaign is True
    assert last.campaign_detection.similar_message_count == 3


def test_genuine_offer_letter_does_not_trigger_mismatch() -> None:
    res = detect_subject_content_mismatch(
        "Your Offer Letter from Google",
        "Attached is your official offer letter with base salary and start date. Please contact the hiring manager with questions.",
    )
    assert res.is_mismatch is False


def test_genuine_interview_invitation_remains_protected() -> None:
    domain_cache.clear()
    campaign_tracker.clear()

    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Recruiting <recruiting@google.com>",
                subject="Selected for Technical Interview",
                body="Congratulations! We would like to schedule your technical interview slot with the hiring manager.",
                authentication_results=(
                    "mx.google.com; spf=pass smtp.mailfrom=google.com; "
                    "dkim=pass header.d=google.com; dmarc=pass header.from=google.com"
                ),
                claimed_company="Google",
            ),
            use_cache=False,
        )
    )
    assert resp.risk_category == "LOW RISK"
    assert resp.opportunity_protection is not None
    assert resp.opportunity_protection.classification == "genuine_verified_opportunity"
    assert resp.opportunity_protection.protected_opportunity is True
