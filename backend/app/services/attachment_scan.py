from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
import shutil
import tempfile
from uuid import uuid4

from fastapi import HTTPException
import structlog

from app.scanners.attachment_analyzer import analyze_extracted_text
from app.scanners.attachment_extractors import extract_attachment_text, validate_upload
from app.schemas.attachments import (
    AttachmentFinding,
    AttachmentMetadata,
    AttachmentScanResponse,
    ExtractedEntities,
    RiskLevel,
    ScanStatus,
)

logger = structlog.get_logger(__name__)

_SEVERITY_WEIGHTS = {
    "critical": 45,
    "high": 25,
    "medium": 15,
    "low": 5,
    "info": 0,
}

_PREVIEW_LIMIT = 1500
_MAX_STORED_RESULTS = 200


class AttachmentScanStore:
    """Bounded in-memory store for attachment scan results."""

    def __init__(self, max_items: int = _MAX_STORED_RESULTS) -> None:
        self._max_items = max_items
        self._results: OrderedDict[str, AttachmentScanResponse] = OrderedDict()

    def save(self, result: AttachmentScanResponse) -> None:
        if result.scan_id in self._results:
            self._results.move_to_end(result.scan_id)
        self._results[result.scan_id] = result
        while len(self._results) > self._max_items:
            self._results.popitem(last=False)

    def get(self, scan_id: str) -> AttachmentScanResponse | None:
        return self._results.get(scan_id)

    def clear(self) -> None:
        self._results.clear()


scan_store = AttachmentScanStore()


def _score_and_level(findings: list[AttachmentFinding], ai_score: int = 0) -> tuple[int, RiskLevel]:
    score = sum(_SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    if ai_score > 0:
        score = max(score, ai_score)
    score = min(100, score)
    if any(f.severity == "critical" for f in findings) or score >= 75:
        return score, "critical"
    if score >= 45:
        return score, "high"
    if score >= 20:
        return score, "medium"
    return score, "low"


def _build_summary(status: ScanStatus, filename: str, risk_level: RiskLevel, findings: list[AttachmentFinding]) -> str:
    if status == "password_protected":
        return f"Attachment '{filename}' is password-protected and could not be inspected."
    if status == "corrupted":
        return f"Attachment '{filename}' is corrupted or malformed and could not be parsed safely."
    if status == "failed":
        return f"Attachment '{filename}' failed scanning."
    non_info = [f for f in findings if f.severity != "info"]
    if not non_info:
        return f"No suspicious indicators were found in '{filename}'."
    return (
        f"Found {len(non_info)} risk indicator(s) in '{filename}' "
        f"(risk level: {risk_level}). Review the evidence before taking action."
    )


def scan_attachment_bytes(
    *,
    filename: str | None,
    content_type: str | None,
    data: bytes,
    sender_email: str | None = None,
    claimed_company: str | None = None,
    subject: str | None = None,
    retain: bool = False,
    store: AttachmentScanStore | None = None,
    retention_dir: Path | None = None,
) -> AttachmentScanResponse:
    safe_name, ext, sha256 = validate_upload(filename, content_type, data)
    scan_id = uuid4().hex
    temp_dir = Path(tempfile.mkdtemp(prefix=f"verimail_{scan_id}_"))
    temp_path = temp_dir / safe_name

    try:
        temp_path.write_bytes(data)
        extraction = extract_attachment_text(temp_path, ext, data)

        if retain and retention_dir is not None:
            retention_dir.mkdir(parents=True, exist_ok=True)
            retained_target = retention_dir / f"{scan_id}_{safe_name}"
            shutil.copy2(temp_path, retained_target)
            logger.info("attachment_retained_by_authorization", scan_id=scan_id, path=str(retained_target))
    finally:
        # Always remove the temporary processing directory & uploaded file
        shutil.rmtree(temp_dir, ignore_errors=True)

    metadata = AttachmentMetadata(
        filename=safe_name,
        extension=ext,
        content_type=content_type,
        detected_type=extraction.detected_type,
        size_bytes=len(data),
        sha256=sha256,
        page_count=extraction.page_count,
        char_count=len(extraction.text),
        password_protected=extraction.password_protected,
        corrupted=extraction.corrupted,
        extraction_method=extraction.extraction_method,
    )

    findings: list[AttachmentFinding] = list(extraction.security_findings)
    entities = ExtractedEntities()
    ai_assessment = None

    if extraction.password_protected:
        scan_status: ScanStatus = "password_protected"
    elif extraction.corrupted:
        scan_status = "corrupted"
    elif extraction.error and not extraction.text:
        scan_status = "failed"
    else:
        scan_status = "completed"
        entities, analysis_findings, ai_assessment = analyze_extracted_text(
            extraction.text,
            filename=safe_name,
            sender_email=sender_email,
            claimed_company=claimed_company,
            subject=subject,
        )
        findings.extend(analysis_findings)

    ai_score = ai_assessment.risk_score if ai_assessment else 0
    risk_score, risk_level = _score_and_level(findings, ai_score=ai_score)
    summary = _build_summary(scan_status, safe_name, risk_level, findings)

    response = AttachmentScanResponse(
        scan_id=scan_id,
        status=scan_status,
        filename=safe_name,
        risk_level=risk_level,
        risk_score=risk_score,
        summary=summary,
        metadata=metadata,
        extracted_text_preview=extraction.text[:_PREVIEW_LIMIT],
        entities=entities,
        findings=findings,
        ai_assessment=ai_assessment,
        retained=bool(retain and retention_dir is not None),
        scanned_at=datetime.now(timezone.utc),
        error=extraction.error,
    )

    target_store = store if store is not None else scan_store
    target_store.save(response)
    return response


def get_attachment_scan_result(scan_id: str, *, store: AttachmentScanStore | None = None) -> AttachmentScanResponse:
    target_store = store if store is not None else scan_store
    result = target_store.get(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Attachment scan '{scan_id}' was not found.")
    return result
