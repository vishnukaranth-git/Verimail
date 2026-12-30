import asyncio
import hashlib

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.database.base import Base
from app.models.intelligence import ScamIndicator, ScanHistory
from app.schemas.gmail import AuthenticationInfo, EmailPreview
from app.services.gmail_pipeline import scan_gmail_message_unified


def test_end_to_end_gmail_pipeline_with_intelligence_and_history() -> None:
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        try:
            async with factory() as session:
                # Seed a confirmed fraudulent sender domain in shared intelligence
                domain_val = "g00gle-careers.xyz"
                ind = ScamIndicator(
                    indicator_type="domain",
                    normalized_value=domain_val,
                    display_value=domain_val,
                    value_hash=hashlib.sha256(domain_val.encode("utf-8")).hexdigest(),
                    report_count=4,
                    unique_reporter_count=4,
                    confidence_score=0.92,
                    verification_status="confirmed_fraud",
                    risk_summary="Confirmed lookalike recruitment scam domain.",
                )
                session.add(ind)
                await session.commit()

                # Simulated Gmail EmailPreview (from MIME parsing)
                preview = EmailPreview(
                    message_id="gmail_msg_001",
                    sender="hr@g00gle-careers.xyz",
                    reply_to="collector@gmail.com",
                    recipient="student@example.edu",
                    subject="Google Internship Offer - Act Immediately",
                    body=(
                        "Congratulations! Direct selection without interview. "
                        "Pay registration fee Rs. 1500 via UPI hr@okaxis and confirm at "
                        "http://bit.ly/fake-google-offer"
                    ),
                    authentication=AuthenticationInfo(
                        authentication_results=(
                            "mx.example; spf=pass smtp.mailfrom=g00gle-careers.xyz; "
                            "dkim=pass header.d=g00gle-careers.xyz; "
                            "dmarc=pass header.from=g00gle-careers.xyz"
                        ),
                        spf="pass",
                        dkim="pass",
                        dmarc="pass",
                    ),
                    sender_domain="g00gle-careers.xyz",
                    urls=["http://bit.ly/fake-google-offer"],
                )

                result = await scan_gmail_message_unified(
                    preview,
                    user_id="user_sub_123",
                    session=session,
                    claimed_company="Google",
                )

                assert result.risk_category == "HIGH RISK"
                assert result.risk_score >= 85
                assert result.sender_verification_status == "auth_passed_not_proof"
                assert result.domain_verification_status == "company_mismatch"
                assert result.url_findings
                assert len(result.signal_scores) == 10

                codes = {f.code for f in result.important_evidence}
                assert "shared_intel_domain_confirmed_fraud" in codes
                assert "suspicious_payment_request" in codes
                assert "company_domain_mismatch" in codes
                assert "reply_to_mismatch" in codes

                # Confirm ScanHistory row persisted without storing raw email body or raw user_id
                rows = (await session.execute(ScanHistory.__table__.select())).mappings().all()
                assert len(rows) == 1
                row = rows[0]
                assert row["scan_type"] == "email"
                assert row["risk_level"] == "HIGH RISK"
                assert row["risk_score"] == result.risk_score
                assert row["user_id_hash"] != "user_sub_123"
                assert row["target_hash"] != "gmail_msg_001"
                assert "registration fee" not in str(dict(row)).lower()
        finally:
            await engine.dispose()

    asyncio.run(run())


def test_end_to_end_gmail_pipeline_legitimate_email() -> None:
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        try:
            async with factory() as session:
                preview = EmailPreview(
                    message_id="gmail_msg_002",
                    sender="recruiting@google.com",
                    recipient="student@example.edu",
                    subject="Interview Invitation",
                    body="We would like to schedule your technical interview at https://careers.google.com/jobs.",
                    authentication=AuthenticationInfo(
                        authentication_results=(
                            "mx.google.com; spf=pass smtp.mailfrom=google.com; "
                            "dkim=pass header.d=google.com; dmarc=pass header.from=google.com"
                        ),
                        spf="pass",
                        dkim="pass",
                        dmarc="pass",
                    ),
                    sender_domain="google.com",
                    urls=["https://careers.google.com/jobs"],
                )
                result = await scan_gmail_message_unified(
                    preview,
                    user_id="user_sub_456",
                    session=session,
                    claimed_company="Google",
                )
                assert result.risk_category == "LOW RISK"
                assert result.risk_score <= 29
                assert "not proof" in result.recommended_action.lower()
                rows = (await session.execute(ScanHistory.__table__.select())).all()
                assert len(rows) == 1
        finally:
            await engine.dispose()

    asyncio.run(run())
