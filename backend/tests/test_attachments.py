import io
from pathlib import Path
import zipfile

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import pytest

from app.api.attachments import router as attachments_router
from app.scanners.attachment_extractors import validate_upload
from app.services.attachment_scan import AttachmentScanStore, scan_attachment_bytes, scan_store

FIXTURES = Path(__file__).parent / "fixtures" / "attachments"


def _make_test_client() -> TestClient:
    app = FastAPI()
    app.include_router(attachments_router, prefix="/api/v1")
    return TestClient(app)


def test_scan_scam_txt_and_entities_and_ai_detection() -> None:
    data = (FIXTURES / "scam_offer.txt").read_bytes()
    result = scan_attachment_bytes(
        filename="scam_offer.txt",
        content_type="text/plain",
        data=data,
        sender_email="careers@google.com",
        claimed_company="Google",
    )
    assert result.status == "completed"
    assert result.risk_level in {"high", "critical"}
    assert result.metadata.extraction_method == "text_decode"
    assert result.retained is False
    assert "hr.onboarding@okaxis" in result.entities.upi_ids
    assert "google.hiring.team2026@gmail.com" in result.entities.emails
    assert "https://bit.ly/fake-offer-portal" in result.entities.urls
    assert result.entities.phone_numbers

    codes = {f.code for f in result.findings}
    assert "registration_fee" in codes
    assert "training_fee" in codes
    assert "security_deposit" in codes
    assert "no_interview_selection" in codes
    assert "upi_id_detected" in codes
    assert "free_webmail_recruiter_contact" in codes
    assert "shortened_url_in_attachment" in codes
    assert "sender_document_domain_mismatch" in codes
    assert "missing_company_details" in codes
    assert result.ai_assessment is not None
    assert result.ai_assessment.risk_score > 0


def test_scan_legitimate_txt_is_low_risk() -> None:
    data = (FIXTURES / "legitimate_offer.txt").read_bytes()
    result = scan_attachment_bytes(
        filename="legitimate_offer.txt",
        content_type="text/plain",
        data=data,
        sender_email="recruiting@google.com",
        claimed_company="Google",
    )
    assert result.status == "completed"
    assert result.risk_level == "low"
    assert result.entities.upi_ids == []
    assert not any(f.category == "payment_request" for f in result.findings)


def test_scan_pdf_extracts_text_and_detects_scam() -> None:
    data = (FIXTURES / "scam_offer.pdf").read_bytes()
    result = scan_attachment_bytes(
        filename="scam_offer.pdf",
        content_type="application/pdf",
        data=data,
        sender_email="fake@unknown-recruiter.xyz",
        claimed_company="Google",
    )
    assert result.status == "completed"
    assert result.metadata.detected_type == "pdf"
    assert result.metadata.extraction_method == "pymupdf"
    assert result.metadata.page_count == 1
    codes = {f.code for f in result.findings}
    assert "registration_fee" in codes
    assert "claimed_company_sender_mismatch" in codes
    assert result.risk_level in {"high", "critical"}


def test_scan_docx_extracts_text_and_detects_scam() -> None:
    data = (FIXTURES / "scam_offer.docx").read_bytes()
    result = scan_attachment_bytes(
        filename="scam_offer.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        data=data,
    )
    assert result.status == "completed"
    assert result.metadata.detected_type == "docx"
    assert result.metadata.extraction_method == "python-docx"
    codes = {f.code for f in result.findings}
    assert "registration_fee" in codes
    assert "upi_id_detected" in codes


def test_scan_png_and_jpg_with_tesseract_ocr() -> None:
    for filename, mime in (("scam_offer.png", "image/png"), ("scam_offer.jpg", "image/jpeg")):
        data = (FIXTURES / filename).read_bytes()
        result = scan_attachment_bytes(filename=filename, content_type=mime, data=data)
        assert result.status == "completed"
        assert result.metadata.extraction_method == "tesseract_ocr"
        assert result.metadata.char_count > 100
        codes = {f.code for f in result.findings}
        assert "registration_fee" in codes or "security_deposit" in codes


def test_password_protected_pdf_handled_safely() -> None:
    data = (FIXTURES / "encrypted_offer.pdf").read_bytes()
    result = scan_attachment_bytes(
        filename="encrypted_offer.pdf",
        content_type="application/pdf",
        data=data,
    )
    assert result.status == "password_protected"
    assert result.metadata.password_protected is True
    assert any(f.code == "document_password_protected" for f in result.findings)


def test_corrupted_pdf_and_png_handled_safely() -> None:
    bad_pdf = b"%PDF-1.4\nnot a valid pdf body at all"
    res_pdf = scan_attachment_bytes(filename="broken.pdf", content_type="application/pdf", data=bad_pdf)
    assert res_pdf.status == "corrupted"
    assert res_pdf.metadata.corrupted is True
    assert any(f.code == "document_corrupted" for f in res_pdf.findings)

    bad_png = b"\x89PNG\r\n\x1a\n" + b"corrupt-bytes"
    res_png = scan_attachment_bytes(filename="broken.png", content_type="image/png", data=bad_png)
    assert res_png.status == "corrupted"
    assert res_png.metadata.corrupted is True


def test_pdf_risky_javascript_marker_flagged() -> None:
    js_pdf = b"%PDF-1.4\n1 0 obj << /JS (app.alert(1)) /OpenAction 1 0 R >> endobj\n"
    res = scan_attachment_bytes(filename="js.pdf", content_type="application/pdf", data=js_pdf)
    codes = {f.code for f in res.findings}
    assert "pdf_javascript_detected" in codes
    assert "pdf_open_action_detected" in codes


def test_docx_macro_and_path_traversal_blocked() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../evil.txt", "boom")
    res = scan_attachment_bytes(
        filename="traversal.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        data=buf.getvalue(),
    )
    assert res.status == "corrupted"
    assert any(f.code == "docx_path_traversal_blocked" for f in res.findings)


def test_validation_rejects_disallowed_extension_spoof_and_oversize() -> None:
    with pytest.raises(HTTPException) as exc_ext:
        validate_upload("malware.exe", "application/octet-stream", b"MZ...")
    assert exc_ext.value.status_code == 415

    with pytest.raises(HTTPException) as exc_mime:
        validate_upload("fake.pdf", "text/plain", b"%PDF-1.4\n")
    assert exc_mime.value.status_code == 415

    with pytest.raises(HTTPException) as exc_magic:
        validate_upload("spoof.pdf", "application/pdf", b"not-a-pdf")
    assert exc_magic.value.status_code == 415

    with pytest.raises(HTTPException) as exc_size:
        validate_upload("big.txt", "text/plain", b"a" * 200, max_size_bytes=100)
    assert exc_size.value.status_code == 413


def test_retention_policy_only_saves_when_authorized(tmp_path: Path) -> None:
    data = (FIXTURES / "scam_offer.txt").read_bytes()
    store = AttachmentScanStore()
    r1 = scan_attachment_bytes(
        filename="scam_offer.txt",
        content_type="text/plain",
        data=data,
        retain=False,
        store=store,
        retention_dir=tmp_path,
    )
    assert r1.retained is False
    assert list(tmp_path.iterdir()) == []

    r2 = scan_attachment_bytes(
        filename="scam_offer.txt",
        content_type="text/plain",
        data=data,
        retain=True,
        store=store,
        retention_dir=tmp_path,
    )
    assert r2.retained is True
    assert len(list(tmp_path.iterdir())) == 1


def test_api_scan_and_get_result_endpoints() -> None:
    scan_store.clear()
    client = _make_test_client()
    data = (FIXTURES / "scam_offer.pdf").read_bytes()

    resp = client.post(
        "/api/v1/attachments/scan",
        files={"file": ("scam_offer.pdf", data, "application/pdf")},
        data={"sender_email": "hr@gmail.com", "claimed_company": "Google"},
    )
    assert resp.status_code == 200
    body = resp.json()
    scan_id = body["scan_id"]
    assert body["status"] == "completed"
    assert body["risk_level"] in {"high", "critical"}

    get_resp = client.get(f"/api/v1/attachments/{scan_id}/result")
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == scan_id

    missing_resp = client.get("/api/v1/attachments/nonexistent-id/result")
    assert missing_resp.status_code == 404
