import asyncio
from datetime import datetime, timezone
from typing import Any

from celery import Task
import structlog

from app.core.config import settings
from app.scanners.url_analyzer import analyze_single_url, extract_urls_from_sources
from app.schemas.gmail import AuthenticationInfo, EmailPreview
from app.schemas.unified_scan import AsyncScanStatusResponse, UnifiedScanRequest
from app.security.company_registry import extract_domain, verify_company_domain
from app.security.domain_intelligence import analyze_domain_intelligence
from app.services.email_scan import scan_email
from app.services.unified_risk import run_unified_scan, unified_scan_store
from app.tasks.celery_app import celery_app

logger = structlog.get_logger(__name__)


class VeriMailTask(Task):
    autoretry_for = (ConnectionError, TimeoutError, OSError)
    retry_backoff = True
    retry_backoff_max = 60
    retry_jitter = True
    max_retries = settings.celery_task_max_retries
    soft_time_limit = settings.celery_task_soft_time_limit
    time_limit = settings.celery_task_time_limit

    def on_failure(self, exc: Exception, task_id: str, args: tuple, kwargs: dict, einfo: Any) -> None:
        scan_id = kwargs.get("scan_id")
        logger.error("celery_task_failed", task_name=self.name, task_id=task_id, scan_id=scan_id, error=str(exc))
        if scan_id:
            unified_scan_store.save_status(
                AsyncScanStatusResponse(
                    scan_id=scan_id,
                    status="failed",
                    progress_percent=100,
                    current_stage="failed",
                    error=str(exc),
                    updated_at=datetime.now(timezone.utc),
                )
            )


@celery_app.task(bind=True, base=VeriMailTask, name="verimail.scan.ai_analysis")
def ai_analysis_task(self: Task, *, scan_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Isolated AI analysis worker task (scoped strictly to provided message payload)."""
    logger.info("task_started", task="ai_analysis", scan_id=scan_id)
    preview = EmailPreview(
        message_id=payload.get("message_id") or scan_id,
        sender=payload.get("from_address"),
        reply_to=payload.get("reply_to"),
        subject=payload.get("subject"),
        body=payload.get("body", ""),
        authentication=AuthenticationInfo(),
        sender_domain=extract_domain(payload.get("from_address")),
        urls=payload.get("urls") or [],
    )
    res = scan_email(preview)
    return res.model_dump()


@celery_app.task(bind=True, base=VeriMailTask, name="verimail.scan.domain_verification")
def domain_verification_task(self: Task, *, scan_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Isolated sender domain verification worker task."""
    logger.info("task_started", task="domain_verification", scan_id=scan_id)
    domain = extract_domain(payload.get("from_address")) or ""
    if not domain:
        return {"domain": "", "findings": []}
    intel, dom_findings = analyze_domain_intelligence(domain)
    comp, comp_findings = verify_company_domain(intel.punycode_domain, claimed_company=payload.get("claimed_company"))
    return {
        "domain_intelligence": intel.model_dump(),
        "company_verification": comp.model_dump(),
        "findings": [f.model_dump() for f in (*dom_findings, *comp_findings)],
    }


@celery_app.task(bind=True, base=VeriMailTask, name="verimail.scan.url_scan")
def url_scan_task(self: Task, *, scan_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Isolated URL extraction and static phishing inspection worker task."""
    logger.info("task_started", task="url_scan", scan_id=scan_id)
    urls, mismatches = extract_urls_from_sources(
        explicit_urls=payload.get("urls") or [],
        html_content=payload.get("html_body"),
        text_content=payload.get("body"),
    )

    async def _run() -> list[dict[str, Any]]:
        out = []
        for u in urls[:25]:
            item = await analyze_single_url(
                u,
                claimed_company=payload.get("claimed_company"),
                sender_domain=extract_domain(payload.get("from_address")),
                anchor_mismatches=mismatches.get(u),
            )
            out.append(item.model_dump())
        return out

    return {"urls": asyncio.run(_run())}


@celery_app.task(bind=True, base=VeriMailTask, name="verimail.scan.attachment_scan")
def attachment_scan_task(self: Task, *, scan_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Isolated attachment findings passthrough task."""
    logger.info("task_started", task="attachment_scan", scan_id=scan_id)
    return {"attachment_findings": payload.get("attachment_findings") or []}


@celery_app.task(bind=True, base=VeriMailTask, name="verimail.scan.orchestrate_email")
def orchestrate_email_scan_task(self: Task, *, scan_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Orchestrates unified email scan with progress tracking and failure handling."""
    now = datetime.now(timezone.utc)
    unified_scan_store.save_status(
        AsyncScanStatusResponse(
            scan_id=scan_id,
            status="in_progress",
            progress_percent=25,
            current_stage="risk_scoring",
            completed_stages=["queued"],
            updated_at=now,
        )
    )
    req = UnifiedScanRequest(**payload)
    result = asyncio.run(run_unified_scan(req, scan_id=scan_id))
    return result.model_dump(mode="json")
