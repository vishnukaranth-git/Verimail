from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import shutil
import zipfile

from fastapi import HTTPException
from PIL import Image, UnidentifiedImageError
import pytesseract

from app.core.config import settings
from app.schemas.attachments import AttachmentFinding

ALLOWED_EXTENSIONS: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg", "image/jpg"},
    ".jpeg": {"image/jpeg", "image/jpg"},
    ".txt": {"text/plain", "application/octet-stream"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
    },
}

_PDF_MAGIC = b"%PDF-"
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
_ZIP_MAGIC = b"PK\x03\x04"
_OLE_ENCRYPTED_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

_RISKY_PDF_MARKERS: tuple[tuple[bytes, str, str], ...] = (
    (b"/JavaScript", "pdf_javascript_detected", "PDF contains embedded JavaScript actions."),
    (b"/JS", "pdf_javascript_detected", "PDF contains embedded JavaScript actions."),
    (b"/Launch", "pdf_launch_action_detected", "PDF contains a /Launch action capable of invoking external programs."),
    (b"/EmbeddedFile", "pdf_embedded_file_detected", "PDF contains embedded file attachments."),
    (b"/OpenAction", "pdf_open_action_detected", "PDF defines an automatic /OpenAction triggered on open."),
)

_WINDOWS_TESSERACT_DEFAULT = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")


@dataclass
class ExtractionResult:
    text: str = ""
    detected_type: str = "unknown"
    extraction_method: str = "none"
    page_count: int | None = None
    password_protected: bool = False
    corrupted: bool = False
    error: str | None = None
    security_findings: list[AttachmentFinding] = field(default_factory=list)


def sanitize_filename(filename: str | None) -> str:
    if not filename:
        raise HTTPException(status_code=422, detail="Attachment filename is required.")
    base = os.path.basename(filename.replace("\\", "/")).replace("\x00", "").strip()
    base = re.sub(r"[^A-Za-z0-9._ -]", "_", base).strip()
    if not base or base in {".", ".."}:
        raise HTTPException(status_code=422, detail="Invalid attachment filename.")
    return base[:180]


def validate_upload(
    filename: str | None,
    content_type: str | None,
    data: bytes,
    *,
    max_size_bytes: int | None = None,
) -> tuple[str, str, str]:
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported file extension '{ext or '(none)'}'. Supported formats: {allowed}.",
        )

    limit = max_size_bytes if max_size_bytes is not None else settings.attachment_max_size_bytes
    if not data:
        raise HTTPException(status_code=422, detail="Uploaded attachment is empty.")
    if len(data) > limit:
        raise HTTPException(
            status_code=413,
            detail=f"Attachment exceeds maximum allowed size of {limit} bytes.",
        )

    normalized_mime = (content_type or "").split(";", 1)[0].strip().lower()
    if normalized_mime and normalized_mime not in ALLOWED_EXTENSIONS[ext]:
        raise HTTPException(
            status_code=415,
            detail=f"MIME type '{normalized_mime}' does not match extension '{ext}'.",
        )

    # Validate magic bytes to catch spoofed extensions/MIME types
    if ext == ".pdf" and not data.startswith(_PDF_MAGIC):
        raise HTTPException(status_code=415, detail="File content does not match PDF signature.")
    if ext == ".png" and not data.startswith(_PNG_MAGIC):
        raise HTTPException(status_code=415, detail="File content does not match PNG signature.")
    if ext in {".jpg", ".jpeg"} and not data.startswith(_JPEG_MAGIC):
        raise HTTPException(status_code=415, detail="File content does not match JPEG signature.")
    if ext == ".docx" and not (data.startswith(_ZIP_MAGIC) or data.startswith(_OLE_ENCRYPTED_MAGIC)):
        raise HTTPException(status_code=415, detail="File content does not match DOCX signature.")

    sha256 = hashlib.sha256(data).hexdigest()
    return safe_name, ext, sha256


def _configure_tesseract() -> None:
    if settings.attachment_tesseract_cmd:
        pytesseract.pytesseract.tesseract_cmd = settings.attachment_tesseract_cmd
        return
    if shutil.which("tesseract") is None and _WINDOWS_TESSERACT_DEFAULT.exists():
        pytesseract.pytesseract.tesseract_cmd = str(_WINDOWS_TESSERACT_DEFAULT)


def _cap_text(text: str) -> str:
    limit = settings.attachment_max_extracted_chars
    if len(text) > limit:
        return text[:limit]
    return text


def extract_pdf(file_path: Path, raw_bytes: bytes) -> ExtractionResult:
    import pymupdf as fitz

    findings: list[AttachmentFinding] = []
    seen_codes: set[str] = set()
    for marker, code, description in _RISKY_PDF_MARKERS:
        if marker in raw_bytes and code not in seen_codes:
            seen_codes.add(code)
            severity = "high" if code in {"pdf_javascript_detected", "pdf_launch_action_detected"} else "medium"
            findings.append(
                AttachmentFinding(
                    code=code,
                    category="document_security",
                    severity=severity,
                    title="Potentially unsafe PDF feature detected",
                    explanation=description,
                    evidence={"marker": marker.decode("ascii", errors="ignore")},
                )
            )

    doc = None
    try:
        doc = fitz.open(str(file_path), filetype="pdf")
        if doc.is_encrypted or doc.needs_pass:
            return ExtractionResult(
                detected_type="pdf",
                extraction_method="pymupdf",
                page_count=len(doc) if not doc.needs_pass else None,
                password_protected=True,
                error="PDF is password-protected and cannot be inspected without a password.",
                security_findings=findings
                + [
                    AttachmentFinding(
                        code="document_password_protected",
                        category="document_security",
                        severity="medium",
                        title="Password-protected PDF",
                        explanation=(
                            "The PDF is encrypted with a password, preventing automated text inspection. "
                            "Attackers sometimes encrypt malicious or fraudulent documents to evade scanners."
                        ),
                    )
                ],
            )

        max_pages = settings.attachment_max_pdf_pages
        page_count = len(doc)
        pages_to_read = min(page_count, max_pages)
        chunks: list[str] = []
        for idx in range(pages_to_read):
            page = doc.load_page(idx)
            chunks.append(page.get_text("text"))

        if page_count > max_pages:
            findings.append(
                AttachmentFinding(
                    code="pdf_page_limit_reached",
                    category="document_security",
                    severity="low",
                    title="PDF page limit reached",
                    explanation=f"Only the first {max_pages} of {page_count} pages were inspected for safety.",
                    evidence={"page_count": page_count, "inspected_pages": max_pages},
                )
            )

        text = _cap_text("\n".join(chunks).strip())
        return ExtractionResult(
            text=text,
            detected_type="pdf",
            extraction_method="pymupdf",
            page_count=page_count,
            security_findings=findings,
        )
    except Exception as exc:
        return ExtractionResult(
            detected_type="pdf",
            extraction_method="pymupdf",
            corrupted=True,
            error=f"Corrupted or unreadable PDF: {exc}",
            security_findings=findings
            + [
                AttachmentFinding(
                    code="document_corrupted",
                    category="document_security",
                    severity="medium",
                    title="Corrupted or malformed PDF",
                    explanation="The PDF could not be parsed safely and may be corrupted or intentionally malformed.",
                    evidence={"error": str(exc)},
                )
            ],
        )
    finally:
        if doc is not None:
            try:
                doc.close()
            except Exception:
                pass


def extract_image(file_path: Path, ext: str) -> ExtractionResult:
    _configure_tesseract()
    detected = "png" if ext == ".png" else "jpeg"
    Image.MAX_IMAGE_PIXELS = settings.attachment_max_image_pixels

    try:
        with Image.open(file_path) as img:
            img.verify()
        with Image.open(file_path) as img:
            width, height = img.size
            if width * height > settings.attachment_max_image_pixels:
                return ExtractionResult(
                    detected_type=detected,
                    extraction_method="tesseract_ocr",
                    corrupted=True,
                    error="Image dimensions exceed safety limit.",
                    security_findings=[
                        AttachmentFinding(
                            code="image_decompression_bomb_blocked",
                            category="document_security",
                            severity="high",
                            title="Oversized image blocked",
                            explanation="Image pixel count exceeded the configured decompression-bomb safety limit.",
                            evidence={"width": width, "height": height, "pixels": width * height},
                        )
                    ],
                )
            gray = img.convert("L")
            text = pytesseract.image_to_string(gray, timeout=15)
            return ExtractionResult(
                text=_cap_text(text.strip()),
                detected_type=detected,
                extraction_method="tesseract_ocr",
                page_count=1,
            )
    except Image.DecompressionBombError as exc:
        return ExtractionResult(
            detected_type=detected,
            extraction_method="tesseract_ocr",
            corrupted=True,
            error=f"Image blocked as decompression bomb: {exc}",
            security_findings=[
                AttachmentFinding(
                    code="image_decompression_bomb_blocked",
                    category="document_security",
                    severity="high",
                    title="Image decompression bomb blocked",
                    explanation="The image exceeded safe pixel limits and was rejected.",
                    evidence={"error": str(exc)},
                )
            ],
        )
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        return ExtractionResult(
            detected_type=detected,
            extraction_method="tesseract_ocr",
            corrupted=True,
            error=f"Corrupted or unreadable image: {exc}",
            security_findings=[
                AttachmentFinding(
                    code="document_corrupted",
                    category="document_security",
                    severity="medium",
                    title="Corrupted or malformed image",
                    explanation="The image file could not be decoded safely.",
                    evidence={"error": str(exc)},
                )
            ],
        )
    except RuntimeError as exc:
        # pytesseract raises RuntimeError on OCR timeout
        return ExtractionResult(
            detected_type=detected,
            extraction_method="tesseract_ocr",
            error=f"OCR processing failed or timed out: {exc}",
            security_findings=[
                AttachmentFinding(
                    code="ocr_processing_error",
                    category="document_security",
                    severity="low",
                    title="OCR extraction failed",
                    explanation="Tesseract OCR could not complete text extraction within the safety timeout.",
                    evidence={"error": str(exc)},
                )
            ],
        )


def extract_docx(file_path: Path, raw_bytes: bytes) -> ExtractionResult:
    findings: list[AttachmentFinding] = []
    if raw_bytes.startswith(_OLE_ENCRYPTED_MAGIC):
        return ExtractionResult(
            detected_type="docx",
            extraction_method="python-docx",
            password_protected=True,
            error="DOCX appears to be password-protected/encrypted.",
            security_findings=[
                AttachmentFinding(
                    code="document_password_protected",
                    category="document_security",
                    severity="medium",
                    title="Password-protected Office document",
                    explanation="Encrypted Office documents cannot be inspected safely without decryption.",
                )
            ],
        )

    # Zip-bomb & macro inspection before passing to python-docx
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > settings.attachment_max_zip_entries:
                return ExtractionResult(
                    detected_type="docx",
                    extraction_method="python-docx",
                    corrupted=True,
                    error="DOCX archive contains too many entries.",
                    security_findings=[
                        AttachmentFinding(
                            code="docx_zip_bomb_blocked",
                            category="document_security",
                            severity="high",
                            title="Suspicious DOCX archive blocked",
                            explanation=f"DOCX archive contained {len(infos)} entries, exceeding safety limit.",
                            evidence={"entry_count": len(infos)},
                        )
                    ],
                )
            total_uncompressed = 0
            for info in infos:
                name_lower = info.filename.lower()
                if ".." in name_lower or name_lower.startswith("/"):
                    return ExtractionResult(
                        detected_type="docx",
                        extraction_method="python-docx",
                        corrupted=True,
                        error="DOCX archive contains unsafe path traversal entry.",
                        security_findings=[
                            AttachmentFinding(
                                code="docx_path_traversal_blocked",
                                category="document_security",
                                severity="critical",
                                title="Malicious DOCX entry path blocked",
                                explanation="The archive contains a path traversal entry.",
                                evidence={"entry": info.filename},
                            )
                        ],
                    )
                if "vbaproject.bin" in name_lower or name_lower.endswith(".bin"):
                    if "vbaproject" in name_lower:
                        findings.append(
                            AttachmentFinding(
                                code="docx_macro_detected",
                                category="document_security",
                                severity="high",
                                title="Embedded macro detected in DOCX",
                                explanation="The document archive contains a VBA macro payload (vbaProject.bin).",
                                evidence={"entry": info.filename},
                            )
                        )
                total_uncompressed += info.file_size
                if total_uncompressed > settings.attachment_max_zip_uncompressed_bytes:
                    return ExtractionResult(
                        detected_type="docx",
                        extraction_method="python-docx",
                        corrupted=True,
                        error="DOCX uncompressed size exceeds safety limit (potential zip bomb).",
                        security_findings=[
                            AttachmentFinding(
                                code="docx_zip_bomb_blocked",
                                category="document_security",
                                severity="high",
                                title="DOCX zip bomb blocked",
                                explanation="Uncompressed archive size exceeded configured safety limit.",
                                evidence={"uncompressed_bytes": total_uncompressed},
                            )
                        ],
                    )
    except zipfile.BadZipFile as exc:
        return ExtractionResult(
            detected_type="docx",
            extraction_method="python-docx",
            corrupted=True,
            error=f"Corrupted DOCX archive: {exc}",
            security_findings=[
                AttachmentFinding(
                    code="document_corrupted",
                    category="document_security",
                    severity="medium",
                    title="Corrupted or malformed DOCX",
                    explanation="The DOCX archive could not be opened safely.",
                    evidence={"error": str(exc)},
                )
            ],
        )

    try:
        from docx import Document

        doc = Document(str(file_path))
        parts: list[str] = [p.text for p in doc.paragraphs if p.text and p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text and cell.text.strip())
                if row_text:
                    parts.append(row_text)
        return ExtractionResult(
            text=_cap_text("\n".join(parts).strip()),
            detected_type="docx",
            extraction_method="python-docx",
            page_count=None,
            security_findings=findings,
        )
    except Exception as exc:
        return ExtractionResult(
            detected_type="docx",
            extraction_method="python-docx",
            corrupted=True,
            error=f"Failed to parse DOCX content: {exc}",
            security_findings=findings
            + [
                AttachmentFinding(
                    code="document_corrupted",
                    category="document_security",
                    severity="medium",
                    title="Corrupted DOCX content",
                    explanation="The DOCX XML structure could not be parsed safely.",
                    evidence={"error": str(exc)},
                )
            ],
        )


def extract_txt(raw_bytes: bytes) -> ExtractionResult:
    sample = raw_bytes[:4096]
    if b"\x00" in sample:
        return ExtractionResult(
            detected_type="txt",
            extraction_method="text_decode",
            corrupted=True,
            error="Binary content detected in TXT attachment.",
            security_findings=[
                AttachmentFinding(
                    code="txt_binary_content_detected",
                    category="document_security",
                    severity="high",
                    title="Binary content disguised as text file",
                    explanation="The uploaded .txt file contains null bytes indicative of binary content.",
                )
            ],
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("latin-1", errors="replace")
    return ExtractionResult(
        text=_cap_text(text.strip()),
        detected_type="txt",
        extraction_method="text_decode",
        page_count=1,
    )


def extract_attachment_text(file_path: Path, ext: str, raw_bytes: bytes) -> ExtractionResult:
    if ext == ".pdf":
        return extract_pdf(file_path, raw_bytes)
    if ext in {".png", ".jpg", ".jpeg"}:
        return extract_image(file_path, ext)
    if ext == ".docx":
        return extract_docx(file_path, raw_bytes)
    if ext == ".txt":
        return extract_txt(raw_bytes)
    return ExtractionResult(corrupted=True, error=f"Unsupported extension: {ext}")
