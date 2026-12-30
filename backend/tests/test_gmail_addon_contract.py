import asyncio
from collections.abc import AsyncIterator
import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.intelligence import router as intelligence_router
from app.api.scan import router as scan_router
from app.database.base import Base
from app.database.session import get_session
from app.services.scan_cache import idempotency_cache
from app.services.unified_risk import unified_scan_store
from app.tasks import scan_tasks

ROOT = Path(__file__).resolve().parents[2]
ADDON_DIR = ROOT / "addons" / "gmail"


def test_appsscript_manifest_valid_and_minimal() -> None:
    manifest = json.loads((ADDON_DIR / "appsscript.json").read_text(encoding="utf-8"))
    assert manifest["runtimeVersion"] == "V8"
    assert set(manifest["oauthScopes"]) == {
        "https://www.googleapis.com/auth/gmail.addons.execute",
        "https://www.googleapis.com/auth/gmail.addons.current.message.readonly",
        "https://www.googleapis.com/auth/script.external_request",
    }
    assert all(u.startswith("https://") for u in manifest["urlFetchWhitelist"])
    assert manifest["addOns"]["common"]["homepageTrigger"]["runFunction"] == "buildHomepageCard"
    assert manifest["addOns"]["common"]["homepageTrigger"]["enabled"] is True
    triggers = manifest["addOns"]["gmail"]["contextualTriggers"]
    assert triggers[0]["onTriggerFunction"] == "buildEmailContextCard"


def test_code_gs_security_and_structure() -> None:
    source = (ADDON_DIR / "Code.gs").read_text(encoding="utf-8")
    for fn in (
        "function buildHomepageCard",
        "function buildEmailContextCard",
        "function onStartScan",
        "function buildFallbackConsentCard",
        "function onFallbackAsyncScan",
        "function buildProgressCard",
        "function onPollAsyncStatus",
        "function buildResultCard",
        "function onOpenReportConfirm",
        "function onConfirmSubmitReport",
        "function buildErrorCard",
    ):
        assert fn in source
    # Never log tokens or mutate user emails
    assert "console.log" not in source
    assert "Logger.log" not in source
    assert ".moveToTrash(" not in source
    assert ".reply(" not in source
    assert ".forward(" not in source


def test_addon_backend_contract_flows(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_broker(*args, **kwargs):
        raise ConnectionError("mocked offline broker for unit test")

    monkeypatch.setattr(scan_tasks.orchestrate_email_scan_task, "delay", _no_broker)

    async def run():
        unified_scan_store.clear()
        idempotency_cache.clear()
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        try:
            app = FastAPI()
            app.include_router(scan_router, prefix="/api/v1")
            app.include_router(intelligence_router, prefix="/api/v1")

            async def override_session() -> AsyncIterator[AsyncSession]:
                async with factory() as session:
                    yield session

            app.dependency_overrides[get_session] = override_session
            client = TestClient(app)

            # Fallback async scan payload matching Code.gs
            scan_resp = client.post(
                "/api/v1/scan/async",
                json={
                    "message_id": "gmail_addon_msg_1",
                    "idempotency_key": "gmail-addon-gmail_addon_msg_1",
                    "from_address": "Google HR <hr@g00gle-careers.xyz>",
                    "reply_to": "collector@gmail.com",
                    "subject": "Urgent Internship Offer",
                    "body": "Direct selection. Pay registration fee Rs. 1500 via UPI hr@okaxis.",
                    "html_body": "<p>Direct selection</p>",
                    "check_dns": False,
                    "check_rdap": False,
                    "check_reputation": False,
                },
            )
            assert scan_resp.status_code == 202
            scan_id = scan_resp.json()["scan_id"]

            # Status endpoint
            st_resp = client.get(f"/api/v1/scan/{scan_id}/status")
            assert st_resp.status_code == 200
            assert st_resp.json()["status"] == "completed"

            # Refresh scan endpoint matching Code.gs
            res_resp = client.get(f"/api/v1/scan/{scan_id}")
            assert res_resp.status_code == 200
            data = res_resp.json()
            for field in (
                "scan_id",
                "risk_category",
                "risk_score",
                "confidence_score",
                "sender_verification_status",
                "domain_verification_status",
                "suspicious_phrases",
                "url_findings",
                "attachment_findings",
                "important_evidence",
                "recommended_action",
            ):
                assert field in data
            assert data["risk_category"] == "HIGH RISK"

            # Report Suspicious payload matching Code.gs
            rep_payload = {
                "indicator_type": "domain",
                "value": "g00gle-careers.xyz",
                "category": "phishing",
                "reason_summary": "Reported from Gmail add-on (HIGH RISK)",
                "consent_given": True,
                "submission_channel": "gmail_addon",
            }
            rep_resp = client.post("/api/v1/reports", json=rep_payload)
            assert rep_resp.status_code == 201
            assert rep_resp.json()["verification_status"] == "unverified"

            # Duplicate prevention
            dup_resp = client.post("/api/v1/reports", json=rep_payload)
            assert dup_resp.status_code == 409
        finally:
            await engine.dispose()

    asyncio.run(run())
