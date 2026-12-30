import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from app.api.scan import router as scan_router
from app.schemas.unified_scan import UnifiedScanResponse
from app.services.scan_cache import idempotency_cache
from app.services.unified_risk import unified_scan_store
from app.tasks import scan_tasks

ROOT = Path(__file__).resolve().parents[2]
EXT_DIR = ROOT / "extension"


def test_extension_files_and_manifest_v3() -> None:
    for rel in (
        "manifest.json",
        "background.js",
        "content.js",
        "popup.html",
        "popup.css",
        "popup.js",
        "styles.css",
        "icons/icon16.png",
        "icons/icon48.png",
        "icons/icon128.png",
    ):
        assert (EXT_DIR / rel).exists(), f"Missing extension file: {rel}"

    manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert set(manifest["permissions"]) == {"storage", "activeTab"}
    assert "https://mail.google.com/*" in manifest["host_permissions"]
    assert "http://127.0.0.1:8000/*" in manifest["host_permissions"]
    assert manifest["background"]["service_worker"] == "background.js"
    assert manifest["content_scripts"][0]["matches"] == ["https://mail.google.com/*"]


def test_extension_security_hygiene() -> None:
    for name in ("background.js", "content.js", "popup.js"):
        src = (EXT_DIR / name).read_text(encoding="utf-8")
        assert "eval(" not in src
        assert "new Function(" not in src
        assert "console.log(" not in src
        assert "http://evil" not in src
        # Never mutate Gmail messages
        assert ".moveToTrash(" not in src
        assert ".deleteMessage(" not in src

    bg = (EXT_DIR / "background.js").read_text(encoding="utf-8")
    assert "sender.id !== chrome.runtime.id" in bg
    assert "/api/v1/scan/async" in bg
    assert "/status" in bg
    assert "/result" in bg
    assert "/api/v1/scan" in bg
    assert "/api/v1/reports" in bg


def test_extension_backend_scan_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    unified_scan_store.clear()
    idempotency_cache.clear()

    def _no_broker(*args, **kwargs):
        raise ConnectionError("mocked offline broker")

    monkeypatch.setattr(scan_tasks.orchestrate_email_scan_task, "delay", _no_broker)

    app = FastAPI()
    app.include_router(scan_router, prefix="/api/v1")
    client = TestClient(app)

    # Exact payload shape produced by buildScanPayload() in extension/background.js
    payload = {
        "message_id": "18f123abc456",
        "idempotency_key": "ext-18f123abc456",
        "from_address": "Google HR <hr@g00gle-careers.xyz>",
        "reply_to": None,
        "subject": "Urgent Internship Offer",
        "body": "Direct selection without interview. Pay registration fee Rs. 1500 via UPI hr@okaxis.",
        "html_body": "<p>Direct selection <a href='http://bit.ly/fake'>Apply</a></p>",
        "urls": ["http://bit.ly/fake"],
        "check_dns": False,
        "check_rdap": False,
        "check_reputation": False,
    }
    r_async = client.post("/api/v1/scan/async", json=payload)
    assert r_async.status_code == 202
    scan_id = r_async.json()["scan_id"]

    r_status = client.get(f"/api/v1/scan/{scan_id}/status")
    assert r_status.status_code == 200
    assert r_status.json()["status"] == "completed"

    r_result = client.get(f"/api/v1/scan/{scan_id}/result")
    assert r_result.status_code == 200
    data = r_result.json()
    assert data["risk_category"] == "HIGH RISK"
    assert data["risk_score"] >= 60
    assert data["suspicious_phrases"]
    assert data["url_findings"]
    assert data["important_evidence"]
    assert data["recommended_action"]


def test_async_status_reads_celery_worker_result(monkeypatch: pytest.MonkeyPatch) -> None:
    unified_scan_store.clear()
    idempotency_cache.clear()
    monkeypatch.setattr(scan_tasks.orchestrate_email_scan_task, "delay", lambda **_: SimpleNamespace(id="celery-task-42"))
    app = FastAPI()
    app.include_router(scan_router, prefix="/api/v1")
    client = TestClient(app)
    payload = {
        "message_id": "message-async-42",
        "idempotency_key": "ext-message-async-42",
        "from_address": "Recruiting <jobs@example.org>",
        "subject": "Interview invitation",
        "body": "The hiring team would like to schedule an interview.",
    }
    submitted = client.post("/api/v1/scan/async", json=payload)
    assert submitted.status_code == 202
    scan_id = submitted.json()["scan_id"]
    assert submitted.json()["task_id"] == "celery-task-42"

    monkeypatch.setattr("app.api.scan._celery_task_snapshot", lambda _: ("STARTED", None))
    running = client.get(f"/api/v1/scan/{scan_id}/status?task_id=celery-task-42")
    assert running.json()["status"] == "in_progress"

    result = UnifiedScanResponse(
        scan_id=scan_id,
        risk_score=12,
        risk_category="LOW RISK",
        confidence_score=0.5,
        confidence_note="Mock Celery result for API contract verification.",
        sender_verification_status="unverified_missing_header",
        domain_verification_status="unverified_domain",
        recommended_action="Verify unexpected offers independently.",
        scanned_at=datetime.now(timezone.utc),
    )
    monkeypatch.setattr("app.api.scan._celery_task_snapshot", lambda _: ("SUCCESS", result.model_dump(mode="json")))
    completed = client.get(f"/api/v1/scan/{scan_id}/status?task_id=celery-task-42")
    assert completed.json()["status"] == "completed"
    fetched = client.get(f"/api/v1/scan/{scan_id}/result")
    assert fetched.status_code == 200
    assert fetched.json()["risk_score"] == 12
