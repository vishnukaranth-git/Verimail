from fastapi import APIRouter, File, Form, UploadFile

from app.core.config import settings
from app.schemas.attachments import AttachmentScanResponse
from app.services.attachment_scan import get_attachment_scan_result, scan_attachment_bytes

router = APIRouter(prefix="/attachments", tags=["attachments"])


@router.post("/scan", response_model=AttachmentScanResponse)
async def scan_attachment(
    file: UploadFile = File(...),
    sender_email: str | None = Form(default=None),
    claimed_company: str | None = Form(default=None),
    subject: str | None = Form(default=None),
    retain: bool = Form(default=False),
) -> AttachmentScanResponse:
    # Read at most max_size + 1 bytes so oversized uploads are rejected without exhausting memory
    max_bytes = settings.attachment_max_size_bytes
    data = await file.read(max_bytes + 1)
    try:
        return scan_attachment_bytes(
            filename=file.filename,
            content_type=file.content_type,
            data=data,
            sender_email=sender_email,
            claimed_company=claimed_company,
            subject=subject,
            retain=retain,
        )
    finally:
        await file.close()


@router.get("/{scan_id}/result", response_model=AttachmentScanResponse)
async def get_scan_result(scan_id: str) -> AttachmentScanResponse:
    return get_attachment_scan_result(scan_id)
