import asyncio
from collections.abc import AsyncIterator
import hashlib
import hmac
from pathlib import Path
import sys
import types

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# Allow importing app.database.session when asyncpg is not installed in the test environment
if "asyncpg" not in sys.modules:
    try:
        import asyncpg  # noqa: F401
    except ImportError:
        _stub = types.ModuleType("asyncpg")
        _stub.paramstyle = "numeric"
        _stub.exceptions = types.SimpleNamespace(PostgresError=Exception, InterfaceError=Exception, Error=Exception)
        sys.modules["asyncpg"] = _stub

from app.api.auth import router as auth_router
from app.core.config import settings
from app.database.base import Base
from app.database.session import get_session
from app.models.intelligence import ScamIndicator, ScamReport, ScanHistory, UserReport
from app.schemas.unified_scan import UnifiedScanRequest
from app.security.auth_rbac import create_signed_token
from app.security.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from app.services.attachment_scan import scan_attachment_bytes
from app.services.unified_risk import run_unified_scan

FIXTURES = Path(__file__).parent / "fixtures" / "attachments"


def _hash_uid(uid: str) -> str:
    return hmac.new(settings.secret_key.get_secret_value().encode("utf-8"), uid.encode("utf-8"), hashlib.sha256).hexdigest()


def test_rbac_tokens_refresh_and_security_headers() -> None:
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware)
    app.include_router(auth_router, prefix="/api/v1")
    client = TestClient(app)

    # Unauthenticated blocked
    r_unauth = client.get("/api/v1/auth/me")
    assert r_unauth.status_code == 401
    assert r_unauth.headers["X-Content-Type-Options"] == "nosniff"
    assert r_unauth.headers["X-Frame-Options"] == "DENY"
    assert r_unauth.headers["Cache-Control"] == "no-store"

    # Regular user token
    user_access = create_signed_token(user_id="alice", role="user", token_type="access")
    user_refresh = create_signed_token(user_id="alice", role="user", token_type="refresh")
    r_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {user_access}"})
    assert r_me.status_code == 200
    assert r_me.json() == {"user_id": "alice", "role": "user"}

    # Regular user denied admin route
    assert client.get("/api/v1/admin/ping", headers={"Authorization": f"Bearer {user_access}"}).status_code == 403

    # Admin allowed on admin route
    admin_access = create_signed_token(user_id="admin1", role="admin", token_type="access")
    assert client.get("/api/v1/admin/ping", headers={"Authorization": f"Bearer {admin_access}"}).status_code == 200

    # Wrong token type rejected
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {user_refresh}"}).status_code == 401

    # Tampered token rejected
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {user_access}x"}).status_code == 401

    # Expired token rejected
    expired = create_signed_token(user_id="alice", role="user", token_type="access", expires_in_seconds=-10)
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401

    # Refresh token issues new pair
    r_ref = client.post("/api/v1/auth/token/refresh", json={"refresh_token": user_refresh})
    assert r_ref.status_code == 200
    assert r_ref.json()["access_token"]
    assert r_ref.json()["refresh_token"]


def test_rate_limit_middleware() -> None:
    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, max_requests=2, window_seconds=60)

    @app.get("/ping")
    async def ping():
        return {"ok": True}

    client = TestClient(app)
    assert client.get("/ping").status_code == 200
    assert client.get("/ping").status_code == 200
    assert client.get("/ping").status_code == 429


def test_account_data_deletion_isolates_users_and_preserves_shared_indicators() -> None:
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        try:
            async with factory() as s:
                ind = ScamIndicator(
                    indicator_type="domain",
                    normalized_value="bad.example",
                    display_value="bad.example",
                    value_hash="hash1",
                )
                s.add(ind)
                await s.flush()
                rep_a = ScamReport(
                    indicator_id=ind.id,
                    reporter_key_hash=_hash_uid("alice"),
                    category="phishing",
                    consent_given=True,
                    reason_summary="Scam",
                    dedup_fingerprint="fp-a",
                )
                rep_b = ScamReport(
                    indicator_id=ind.id,
                    reporter_key_hash=_hash_uid("bob"),
                    category="phishing",
                    consent_given=True,
                    reason_summary="Scam",
                    dedup_fingerprint="fp-b",
                )
                s.add_all([rep_a, rep_b])
                await s.flush()
                s.add(UserReport(user_id_hash=_hash_uid("alice"), report_id=rep_a.id))
                s.add(UserReport(user_id_hash=_hash_uid("bob"), report_id=rep_b.id))
                s.add(ScanHistory(user_id_hash=_hash_uid("alice"), scan_type="email", target_hash="t1", risk_level="low"))
                s.add(ScanHistory(user_id_hash=_hash_uid("bob"), scan_type="email", target_hash="t2", risk_level="high"))
                await s.commit()

            app = FastAPI()
            app.include_router(auth_router, prefix="/api/v1")

            async def override_session() -> AsyncIterator[AsyncSession]:
                async with factory() as session:
                    yield session

            app.dependency_overrides[get_session] = override_session
            client = TestClient(app)

            alice_token = create_signed_token(user_id="alice", role="user")
            resp = client.delete("/api/v1/account/data", headers={"Authorization": f"Bearer {alice_token}"})
            assert resp.status_code == 200
            body = resp.json()
            assert body["user_reports_removed"] == 1
            assert body["scan_history_removed"] == 1

            # Verify Bob's records and shared ScamIndicator remain intact
            async with factory() as s:
                assert len((await s.execute(UserReport.__table__.select())).all()) == 1
                assert len((await s.execute(ScanHistory.__table__.select())).all()) == 1
                assert len((await s.execute(ScamIndicator.__table__.select())).all()) == 1
        finally:
            await engine.dispose()

    asyncio.run(run())


def test_qa_scenario_matrix() -> None:
    auth_pass_google = (
        "mx.google.com; spf=pass smtp.mailfrom=google.com; "
        "dkim=pass header.d=google.com; dmarc=pass header.from=google.com"
    )

    # 1. Genuine internship offer
    s1 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Google Recruiting <recruiting@google.com>",
                subject="Software Engineering Internship Offer",
                body="Congratulations on completing interviews. View offer at https://careers.google.com/offers.",
                authentication_results=auth_pass_google,
                claimed_company="Google",
            )
        )
    )
    assert s1.risk_category == "LOW RISK"

    # 2. Fake internship offer requesting registration fee
    s2 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="hr@fake-internships.xyz",
                subject="Internship Offer Letter",
                body="Please pay registration fee Rs. 1500 immediately to confirm your seat.",
                claimed_company="Google",
            )
        )
    )
    assert s2.risk_category == "HIGH RISK"

    # 3. Fake job offer with joining fee
    s3 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="jobs@acme-recruiting.xyz",
                subject="Job Offer",
                body="Direct selection without interview. Pay joining fee Rs. 4000 via wire transfer.",
            )
        )
    )
    assert s3.risk_category in {"SUSPICIOUS", "HIGH RISK"}

    # 4. Impersonation of real company
    s4 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Microsoft HR <hr@rnicrosoft.com>",
                subject="Offer from Microsoft",
                body="Please review your offer.",
                claimed_company="Microsoft",
            )
        )
    )
    assert s4.risk_category == "HIGH RISK"
    assert s4.domain_verification_status == "company_mismatch"

    # 5. Suspicious recruiter using free email provider
    s5 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Amazon Hiring <amazon.hr.jobs@gmail.com>",
                subject="Amazon Offer",
                body="Act immediately within 24 hours to accept.",
                claimed_company="Amazon",
            )
        )
    )
    assert s5.risk_category in {"SUSPICIOUS", "HIGH RISK"}
    assert any(f.code == "free_email_for_company_recruiter" for f in s5.important_evidence)

    # 6. Legitimate company email with missing auth records
    s6 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="recruiting@google.com",
                subject="Interview scheduling",
                body="Please select a slot for your interview.",
                claimed_company="Google",
                authentication_results=None,
            )
        )
    )
    assert s6.sender_verification_status == "unverified_missing_header"
    assert s6.risk_category == "LOW RISK"

    # 7. Properly authenticated email from a fraudulent domain
    s7 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Google HR <hr@g00gle-careers.xyz>",
                subject="Offer Letter",
                body="Please verify your details.",
                authentication_results=(
                    "mx.example; spf=pass smtp.mailfrom=g00gle-careers.xyz; "
                    "dkim=pass header.d=g00gle-careers.xyz; dmarc=pass header.from=g00gle-careers.xyz"
                ),
                claimed_company="Google",
            )
        )
    )
    assert s7.sender_verification_status == "auth_passed_not_proof"
    assert s7.risk_category == "HIGH RISK"

    # 8. Phishing login URL
    s8 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="security@unverified.xyz",
                subject="Action required",
                html_body='<a href="http://paypa1.com/login">https://paypal.com/signin</a>',
                claimed_company="PayPal",
            )
        )
    )
    assert s8.risk_category == "HIGH RISK"

    # 9. Suspicious PDF offer letter
    pdf_res = scan_attachment_bytes(
        filename="scam_offer.pdf",
        content_type="application/pdf",
        data=(FIXTURES / "scam_offer.pdf").read_bytes(),
    )
    assert pdf_res.risk_level in {"high", "critical"}

    # 10. Genuine offer letter
    good_res = scan_attachment_bytes(
        filename="legitimate_offer.txt",
        content_type="text/plain",
        data=(FIXTURES / "legitimate_offer.txt").read_bytes(),
        sender_email="recruiting@google.com",
        claimed_company="Google",
    )
    assert good_res.risk_level == "low"

    # 11. Suspicious UPI payment request
    s11 = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="hr@quickhire.xyz",
                subject="Seat confirmation",
                body="Pay via UPI scammer.hr@okaxis to confirm your job offer.",
                claimed_company="Microsoft",
            )
        )
    )
    assert s11.risk_category == "HIGH RISK"
