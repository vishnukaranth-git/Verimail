import asyncio

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.gmail_actions import router as gmail_actions_router
from app.schemas.unified_scan import UnifiedScanRequest
from app.services.opportunity_protection import campaign_tracker
from app.services.scan_cache import domain_cache
from app.services.unified_risk import run_unified_scan


def test_genuine_offer_and_interview_invitation_are_protected() -> None:
    domain_cache.clear()
    campaign_tracker.clear()

    offer = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Google Recruiting <recruiting@google.com>",
                subject="Software Engineering Internship Offer Letter",
                body="We are pleased to extend this offer letter following your interviews. No fee is ever required.",
                authentication_results=(
                    "mx.google.com; spf=pass smtp.mailfrom=google.com; "
                    "dkim=pass header.d=google.com; dmarc=pass header.from=google.com"
                ),
                claimed_company="Google",
            ),
            use_cache=False,
        )
    )
    assert offer.opportunity_protection is not None
    assert offer.opportunity_protection.is_career_related is True
    assert offer.opportunity_protection.classification == "genuine_verified_opportunity"
    assert offer.opportunity_protection.protected_opportunity is True
    assert offer.opportunity_protection.never_auto_action is True

    interview = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="HR Team <talent@startup-example.com>",
                subject="Technical Interview Invitation",
                body="Thank you for applying. Please schedule your technical interview slot.",
                authentication_results=None,
            ),
            use_cache=False,
        )
    )
    assert interview.opportunity_protection is not None
    assert interview.opportunity_protection.classification == "potential_opportunity_unverified"
    assert interview.opportunity_protection.protected_opportunity is True


def test_fake_offer_and_internship_scam_never_overridden() -> None:
    domain_cache.clear()
    campaign_tracker.clear()

    fake = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Google HR <hr@g00gle-careers.xyz>",
                subject="Internship Offer Letter - Direct Selection",
                body="Congratulations! Selected without interview. Pay registration fee Rs. 1500 via UPI hr@okaxis.",
                claimed_company="Google",
            ),
            use_cache=False,
        )
    )
    assert fake.risk_category == "HIGH RISK"
    assert fake.opportunity_protection is not None
    assert fake.opportunity_protection.classification == "confirmed_phishing_or_fraudulent_offer"
    assert fake.opportunity_protection.protected_opportunity is False


def test_repetitive_course_ads_detected_as_campaign_promo_not_phishing() -> None:
    domain_cache.clear()
    campaign_tracker.clear()

    last_resp = None
    for _ in range(3):
        last_resp = asyncio.run(
            run_unified_scan(
                UnifiedScanRequest(
                    from_address="Marketing <promo@learncourse-ads.net>",
                    subject="Enroll now: Python Bootcamp batch starting soon",
                    body="Limited seats! Flat 20% off webinar discount. Click unsubscribe anytime.",
                ),
                use_cache=False,
            )
        )
    assert last_resp is not None
    assert last_resp.campaign_detection is not None
    assert last_resp.campaign_detection.is_repetitive_campaign is True
    assert last_resp.campaign_detection.similar_message_count == 3
    assert last_resp.opportunity_protection is not None
    assert last_resp.opportunity_protection.classification == "unwanted_promotional_email"


def test_gmail_action_endpoints_require_confirmation() -> None:
    app = FastAPI()
    app.include_router(gmail_actions_router, prefix="/api/v1")
    client = TestClient(app)

    for path in (
        "/api/v1/gmail/actions/report-spam",
        "/api/v1/gmail/actions/block-sender",
        "/api/v1/gmail/actions/report-phishing",
    ):
        # Unconfirmed rejected
        r_no = client.post(path, json={"sender_email": "spam@example.net", "confirmed": False})
        assert r_no.status_code == 422

        # Confirmed succeeds honestly with OAuth scope requirement
        r_ok = client.post(path, json={"sender_email": "spam@example.net", "confirmed": True})
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["executed_remotely"] is False
        assert body["requires_oauth_scope"]
        assert body["native_gmail_instruction"]
