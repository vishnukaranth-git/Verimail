import asyncio

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from app.api.scan import router as scan_router
from app.core.config import settings
from app.schemas.unified_scan import (
    AttachmentFindingInput,
    SharedIntelligenceHit,
    UnifiedScanRequest,
)
from app.services.scan_cache import ScanCache, domain_cache, idempotency_cache, latency_tracker
from app.services.unified_risk import run_unified_scan, unified_scan_store


def _make_client() -> TestClient:
    app = FastAPI()
    app.include_router(scan_router, prefix="/api/v1")
    return TestClient(app)


@pytest.fixture(autouse=True)
def _clean_state():
    unified_scan_store.clear()
    domain_cache.clear()
    idempotency_cache.clear()
    latency_tracker.clear()


def test_genuine_offer_is_low_risk_with_caveat() -> None:
    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Google Recruiting <recruiting@google.com>",
                subject="Software Engineering Internship Offer",
                body="We are pleased to offer you an internship. View details at https://careers.google.com/offers.",
                authentication_results=(
                    "mx.google.com; spf=pass smtp.mailfrom=google.com; "
                    "dkim=pass header.d=google.com; dmarc=pass header.from=google.com"
                ),
                claimed_company="Google",
            )
        )
    )
    assert resp.risk_category == "LOW RISK"
    assert resp.risk_score <= 29
    assert resp.domain_verification_status == "verified_company_domain:Google"
    assert resp.sender_verification_status == "auth_passed_not_proof"
    assert "not proof" in resp.recommended_action.lower()
    assert len(resp.signal_scores) == 10


def test_fake_recruitment_and_payment_scam_is_high_risk() -> None:
    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="Google HR <google.jobs2026@gmail.com>",
                subject="Urgent Offer Letter - Direct Selection",
                body=(
                    "Congratulations! Direct selection without any interview. "
                    "Act immediately within 24 hours. Pay registration fee Rs. 1500 and "
                    "training fee Rs. 3000 via UPI hr.jobs@okaxis."
                ),
                claimed_company="Google",
                attachment_findings=[
                    AttachmentFindingInput(
                        code="registration_fee",
                        severity="high",
                        title="Registration fee in PDF",
                        explanation="PDF offer letter demands a registration fee.",
                    )
                ],
                shared_intelligence_hits=[
                    SharedIntelligenceHit(
                        indicator_type="upi_id",
                        value="hr.jobs@okaxis",
                        verification_status="confirmed_fraud",
                        report_count=5,
                        confidence_score=0.95,
                    )
                ],
            )
        )
    )
    assert resp.risk_category == "HIGH RISK"
    assert resp.risk_score >= 60
    assert resp.suspicious_phrases
    assert resp.attachment_findings
    assert any(f.code == "suspicious_payment_request" for f in resp.important_evidence)
    assert any(f.what_detected and f.why_it_matters for f in resp.important_evidence)


def test_phishing_email_and_company_impersonation() -> None:
    resp = asyncio.run(
        run_unified_scan(
            UnifiedScanRequest(
                from_address="PayPal Security <alerts@paypa1.com>",
                reply_to="collector@evil-reply.xyz",
                subject="Verify your PayPal account",
                html_body='<a href="http://203.0.113.10/login">https://paypal.com/signin</a>',
                authentication_results=(
                    "mx.example; spf=fail smtp.mailfrom=bad@other.org; "
                    "dkim=fail header.d=other.org; dmarc=fail header.from=paypa1.com"
                ),
                claimed_company="PayPal",
            )
        )
    )
    assert resp.risk_category == "HIGH RISK"
    assert resp.domain_verification_status == "company_mismatch"
    assert resp.sender_verification_status == "failed_or_misaligned"
    codes = {f.code for f in resp.important_evidence}
    assert "lookalike_domain_detected" in codes
    assert "company_domain_mismatch" in codes
    assert "reply_to_mismatch" in codes
    assert "html_anchor_text_mismatch" in codes


def test_domain_cache_behavior() -> None:
    req = UnifiedScanRequest(
        from_address="hr@google.com",
        body="Hello candidate",
        claimed_company="Google",
    )
    first = asyncio.run(run_unified_scan(req, use_cache=True))
    second = asyncio.run(run_unified_scan(req, use_cache=True))
    assert first.cached is False
    assert second.cached is True
    assert domain_cache.hits >= 1


def test_cache_ttl_and_eviction() -> None:
    cache = ScanCache(default_ttl=60, max_items=2)
    cache.set("a", {"v": 1})
    cache.set("b", {"v": 2})
    cache.set("c", {"v": 3})  # evicts "a"
    assert cache.get("a") is None
    assert cache.get("b") == {"v": 2}
    assert cache.get("c") == {"v": 3}


def test_sync_async_explanation_and_idempotency_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.tasks import scan_tasks

    def _no_broker(*args, **kwargs):
        raise ConnectionError("mocked offline broker")

    monkeypatch.setattr(scan_tasks.orchestrate_email_scan_task, "delay", _no_broker)
    client = _make_client()

    # Sync scan
    r_sync = client.post(
        "/api/v1/scan",
        json={
            "from_address": "Google Careers <hr@g00gle-careers.xyz>",
            "subject": "Offer",
            "body": "Please pay processing fee to confirm.",
            "claimed_company": "Google",
        },
    )
    assert r_sync.status_code == 200
    scan_id = r_sync.json()["scan_id"]
    assert r_sync.json()["risk_category"] == "HIGH RISK"

    # Retrieve by scan_id
    r_get = client.get(f"/api/v1/scan/{scan_id}")
    assert r_get.status_code == 200
    assert r_get.json()["scan_id"] == scan_id

    # Explanation endpoint
    r_exp = client.get(f"/api/v1/scan/{scan_id}/explanation")
    assert r_exp.status_code == 200
    assert r_exp.json()["explanations"]
    assert "what_detected" in r_exp.json()["explanations"][0]
    assert "why_it_matters" in r_exp.json()["explanations"][0]

    # Async scan with idempotency key (falls back safely when broker isn't running)
    r_async_1 = client.post(
        "/api/v1/scan/async",
        json={
            "idempotency_key": "msg-abc-123",
            "from_address": "jobs@google.com",
            "body": "Interview invite.",
            "claimed_company": "Google",
        },
    )
    assert r_async_1.status_code == 202
    async_id = r_async_1.json()["scan_id"]
    assert r_async_1.json()["duplicate_reused"] is False

    # Duplicate async request reuses existing scan_id
    r_async_2 = client.post(
        "/api/v1/scan/async",
        json={
            "idempotency_key": "msg-abc-123",
            "from_address": "jobs@google.com",
            "body": "Interview invite.",
            "claimed_company": "Google",
        },
    )
    assert r_async_2.status_code == 202
    assert r_async_2.json()["duplicate_reused"] is True
    assert r_async_2.json()["scan_id"] == async_id

    # Status & result endpoints
    r_status = client.get(f"/api/v1/scan/{async_id}/status")
    assert r_status.status_code == 200
    assert r_status.json()["status"] == "completed"
    assert r_status.json()["progress_percent"] == 100

    r_result = client.get(f"/api/v1/scan/{async_id}/result")
    assert r_result.status_code == 200
    assert r_result.json()["scan_id"] == async_id

    # Latency metrics endpoint
    r_metrics = client.get("/api/v1/scan/metrics/latency")
    assert r_metrics.status_code == 200
    assert r_metrics.json()["count"] >= 2


def test_oversized_email_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "scan_max_email_bytes", 50)
    client = _make_client()
    r = client.post(
        "/api/v1/scan",
        json={"from_address": "a@example.com", "body": "x" * 100},
    )
    assert r.status_code == 413
