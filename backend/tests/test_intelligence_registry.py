import asyncio
from collections.abc import AsyncIterator
import sys
import types

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

# Allow importing app.database.session in environments without asyncpg installed;
# all DB operations in these tests execute against a real SQLite async engine via dependency override.
if "asyncpg" not in sys.modules:
    try:
        import asyncpg  # noqa: F401
    except ImportError:
        _stub = types.ModuleType("asyncpg")
        _stub.paramstyle = "numeric"
        _stub.exceptions = types.SimpleNamespace(
            PostgresError=Exception,
            InterfaceError=Exception,
            Error=Exception,
        )
        sys.modules["asyncpg"] = _stub

from app.api.intelligence import router as intelligence_router
from app.core.config import settings
from app.database.base import Base
from app.database.session import get_session
from app.models.intelligence import IndicatorEvidence, ScamIndicator, ScanHistory, VerifiedCompany, VerifiedCompanyDomain
from app.services.intelligence_registry import normalize_indicator_value


async def _create_test_sessionmaker():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return engine, async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


def _make_app_and_client(session_factory):
    app = FastAPI()
    app.include_router(intelligence_router, prefix="/api/v1")

    async def override_get_session() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_session] = override_get_session
    return app, TestClient(app)


def test_normalization_rules() -> None:
    assert normalize_indicator_value("email", "  HR@FakeCorp.COM ") == "hr@fakecorp.com"
    assert normalize_indicator_value("domain", "https://Evil.COM/login/") == "evil.com"
    assert normalize_indicator_value("phone", "+91 (987) 654-3210") == "+919876543210"
    assert normalize_indicator_value("upi_id", "  Scammer.HR@OKAXIS ") == "scammer.hr@okaxis"
    assert normalize_indicator_value("url", "HTTPS://Example.COM/path/?b=2&a=1#frag") == "https://example.com/path?a=1&b=2"
    assert normalize_indicator_value("recruiter_identity", "  John   Doe  HR ") == "john doe hr"


def test_report_submission_consent_dedup_and_single_report_not_confirmed() -> None:
    async def run():
        engine, factory = await _create_test_sessionmaker()
        try:
            _, client = _make_app_and_client(factory)

            # Consent required
            r_no_consent = client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "email",
                    "value": "scam@example.xyz",
                    "category": "job_scam",
                    "reason_summary": "Asked for registration fee via UPI",
                    "consent_given": False,
                    "reporter_id": "user-1",
                },
            )
            assert r_no_consent.status_code == 422

            # Valid report with forbidden metadata key (should be stripped)
            r1 = client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "email",
                    "value": "SCAM@Example.XYZ",
                    "category": "fee_fraud",
                    "reason_summary": "Requested Rs. 2000 registration fee",
                    "claimed_company": "Google",
                    "consent_given": True,
                    "reporter_id": "user-1",
                    "evidence": [
                        {
                            "evidence_type": "user_signal",
                            "evidence_code": "fee_requested",
                            "severity": "high",
                            "summary": "Registration fee mentioned",
                            "metadata": {"body": "SECRET FULL EMAIL", "amount": 2000},
                        }
                    ],
                },
            )
            assert r1.status_code == 201
            b1 = r1.json()
            assert b1["normalized_value"] == "scam@example.xyz"
            assert b1["report_status"] == "pending"
            assert b1["verification_status"] == "unverified"  # Never confirmed_fraud from 1 unverified report
            assert b1["confidence_score"] < 0.5
            assert b1["report_count"] == 1

            # Verify forbidden metadata key was stripped from DB
            async with factory() as s:
                ev = (await s.execute(IndicatorEvidence.__table__.select())).mappings().first()
                assert ev is not None
                assert "body" not in ev["metadata_json"]
                assert ev["metadata_json"]["amount"] == 2000

            # Duplicate report from same reporter rejected
            r_dup = client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "email",
                    "value": "scam@example.xyz",
                    "category": "fee_fraud",
                    "reason_summary": "Duplicate report attempt",
                    "consent_given": True,
                    "reporter_id": "user-1",
                },
            )
            assert r_dup.status_code == 409

            # Second distinct reporter increments report_count and last_seen
            r2 = client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "email",
                    "value": "scam@example.xyz",
                    "category": "job_scam",
                    "reason_summary": "Also asked me for a deposit",
                    "consent_given": True,
                    "reporter_id": "user-2",
                },
            )
            assert r2.status_code == 201
            assert r2.json()["report_count"] == 2
            assert r2.json()["verification_status"] == "unverified"

            # Third distinct reporter escalates to suspicious (still not confirmed_fraud)
            r3 = client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "email",
                    "value": "scam@example.xyz",
                    "category": "job_scam",
                    "reason_summary": "Third corroborating report",
                    "consent_given": True,
                    "reporter_id": "user-3",
                },
            )
            assert r3.status_code == 201
            assert r3.json()["verification_status"] == "suspicious"

            # Check lookup exposes no private reporter hashes
            chk = client.get("/api/v1/intelligence/check", params={"email": "SCAM@example.xyz"})
            assert chk.status_code == 200
            chk_body = chk.json()
            assert chk_body["found"] is True
            assert "reporter_key_hash" not in chk.text
            assert "user_id_hash" not in chk.text
            assert chk_body["indicators"][0]["report_count"] == 3
        finally:
            await engine.dispose()

    asyncio.run(run())


def test_domain_lookup_verified_company_and_statistics_and_admin_review(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run():
        engine, factory = await _create_test_sessionmaker()
        monkeypatch.setattr(settings, "admin_api_key", SecretStr("test-admin-secret"))
        try:
            # Seed verified company & domain + scan history
            async with factory() as s:
                comp = VerifiedCompany(slug="google", name="Google", aliases="Alphabet", verification_status="verified")
                s.add(comp)
                await s.flush()
                s.add(VerifiedCompanyDomain(company_id=comp.id, domain="google.com", is_primary=True))
                s.add(ScanHistory(scan_type="email", target_hash="abc123", risk_level="high", risk_score=80, indicator_count=2))
                await s.commit()

            _, client = _make_app_and_client(factory)

            # Submit domain, upi_id, and email reports
            r_dom = client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "impersonation_domain",
                    "value": "g00gle-careers.xyz",
                    "category": "impersonation",
                    "reason_summary": "Impersonates Google recruitment",
                    "consent_given": True,
                    "reporter_id": "user-a",
                },
            )
            assert r_dom.status_code == 201
            report_id = r_dom.json()["report_id"]

            client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "email",
                    "value": "hr@g00gle-careers.xyz",
                    "category": "impersonation",
                    "reason_summary": "Fake Google HR address",
                    "consent_given": True,
                    "reporter_id": "user-a",
                },
            )
            client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "upi_id",
                    "value": "fakehr@okaxis",
                    "category": "upi_fraud",
                    "reason_summary": "Requested fee over UPI",
                    "consent_given": True,
                    "reporter_id": "user-a",
                },
            )

            # Official domain check
            official = client.get("/api/v1/intelligence/domain/google.com")
            assert official.status_code == 200
            assert official.json()["is_verified_company_domain"] is True
            assert official.json()["verified_company_name"] == "Google"

            # Impersonation domain check with related email count
            imp = client.get("/api/v1/intelligence/domain/g00gle-careers.xyz")
            assert imp.status_code == 200
            assert imp.json()["is_verified_company_domain"] is False
            assert imp.json()["related_email_count"] == 1
            assert len(imp.json()["indicators"]) == 1

            # Check UPI lookup
            upi_chk = client.get("/api/v1/intelligence/check", params={"upi_id": "fakehr@okaxis"})
            assert upi_chk.status_code == 200
            assert upi_chk.json()["found"] is True

            # Admin review requires valid key
            unauth = client.post(
                f"/api/v1/admin/reports/{report_id}/review",
                json={"action": "verify", "reviewed_by": "admin1", "review_notes": "Confirmed lookalike"},
            )
            assert unauth.status_code == 403

            # Admin verifies report -> indicator becomes confirmed_fraud
            verified = client.post(
                f"/api/v1/admin/reports/{report_id}/review",
                headers={"X-Admin-Key": "test-admin-secret"},
                json={"action": "verify", "reviewed_by": "admin1", "review_notes": "Confirmed lookalike"},
            )
            assert verified.status_code == 200
            assert verified.json()["report_status"] == "verified"
            assert verified.json()["verification_status"] == "confirmed_fraud"

            # Appeal flow -> disputed
            appealed = client.post(
                f"/api/v1/admin/reports/{report_id}/review",
                headers={"X-Admin-Key": "test-admin-secret"},
                json={
                    "action": "appeal",
                    "reviewed_by": "admin1",
                    "review_notes": "Owner appealed",
                    "appeal_reason": "Claimed legitimate subsidiary",
                },
            )
            assert appealed.status_code == 200
            assert appealed.json()["verification_status"] == "disputed"

            # Overturn flow -> cleared
            overturned = client.post(
                f"/api/v1/admin/reports/{report_id}/review",
                headers={"X-Admin-Key": "test-admin-secret"},
                json={"action": "overturn", "reviewed_by": "admin2", "review_notes": "Verified ownership"},
            )
            assert overturned.status_code == 200
            assert overturned.json()["verification_status"] == "cleared"

            # Statistics endpoint
            stats = client.get("/api/v1/intelligence/statistics")
            assert stats.status_code == 200
            sb = stats.json()
            assert sb["total_indicators"] == 3
            assert sb["total_reports"] == 3
            assert sb["total_verified_companies"] == 1
            assert sb["total_verified_domains"] == 1
        finally:
            await engine.dispose()

    asyncio.run(run())


def test_rate_limit_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run():
        engine, factory = await _create_test_sessionmaker()
        monkeypatch.setattr(settings, "report_rate_limit_per_hour", 2)
        try:
            _, client = _make_app_and_client(factory)
            for idx in range(2):
                r = client.post(
                    "/api/v1/reports",
                    json={
                        "indicator_type": "domain",
                        "value": f"spam{idx}.example",
                        "category": "phishing",
                        "reason_summary": "Phishing domain report",
                        "consent_given": True,
                        "reporter_id": "rate-limited-user",
                    },
                )
                assert r.status_code == 201

            r_blocked = client.post(
                "/api/v1/reports",
                json={
                    "indicator_type": "domain",
                    "value": "spam3.example",
                    "category": "phishing",
                    "reason_summary": "Over limit",
                    "consent_given": True,
                    "reporter_id": "rate-limited-user",
                },
            )
            assert r_blocked.status_code == 429
        finally:
            await engine.dispose()

    asyncio.run(run())
