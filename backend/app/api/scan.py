from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query
from starlette.concurrency import run_in_threadpool

from app.schemas.unified_scan import (
    AsyncScanStatusResponse,
    AsyncScanSubmitResponse,
    LatencyStatsResponse,
    ScanExplanationResponse,
    UnifiedScanRequest,
    UnifiedScanResponse,
)
from app.services.scan_cache import idempotency_cache, latency_tracker
from app.services.unified_risk import (
    get_unified_scan,
    get_unified_scan_explanation,
    run_unified_scan,
    unified_scan_store,
)

router = APIRouter(prefix="/scan", tags=["scan"])


def _celery_task_snapshot(task_id: str) -> tuple[str, object | None]:
    from celery.result import AsyncResult

    from app.tasks.celery_app import celery_app

    result = AsyncResult(task_id, app=celery_app)
    return result.state, result.result if result.ready() else None


@router.get("/metrics/latency", response_model=LatencyStatsResponse)
async def get_scan_latency_metrics() -> LatencyStatsResponse:
    return LatencyStatsResponse(**latency_tracker.stats())


@router.post("/async", response_model=AsyncScanSubmitResponse, status_code=202)
async def submit_async_scan(payload: UnifiedScanRequest) -> AsyncScanSubmitResponse:
    # Idempotency key check to avoid duplicate scans
    if payload.idempotency_key:
        existing_id = idempotency_cache.get(f"idem:{payload.idempotency_key}")
        if existing_id:
            existing_status = unified_scan_store.get_status(str(existing_id))
            existing_task_id = idempotency_cache.get(f"task:{existing_id}")
            return AsyncScanSubmitResponse(
                scan_id=str(existing_id),
                status=existing_status.status if existing_status else "queued",
                idempotency_key=payload.idempotency_key,
                duplicate_reused=True,
                task_id=str(existing_task_id) if existing_task_id else None,
                message="Duplicate scan request ignored; returning existing scan_id.",
            )

    scan_id = uuid4().hex
    now = datetime.now(timezone.utc)
    if payload.idempotency_key:
        idempotency_cache.set(f"idem:{payload.idempotency_key}", scan_id)

    unified_scan_store.save_status(
        AsyncScanStatusResponse(
            scan_id=scan_id,
            status="queued",
            progress_percent=5,
            current_stage="queued",
            completed_stages=[],
            updated_at=now,
        )
    )

    task_id: str | None = None
    try:
        from app.tasks.scan_tasks import orchestrate_email_scan_task

        async_res = orchestrate_email_scan_task.delay(scan_id=scan_id, payload=payload.model_dump())
        task_id = getattr(async_res, "id", None)
        if task_id:
            idempotency_cache.set(f"task:{scan_id}", str(task_id))
        else:
            await run_unified_scan(payload, scan_id=scan_id)
    except Exception:
        # Safe fallback: if broker/Celery is unavailable, execute scan directly in-process
        await run_unified_scan(payload, scan_id=scan_id)

    final_status = unified_scan_store.get_status(scan_id)
    return AsyncScanSubmitResponse(
        scan_id=scan_id,
        status=final_status.status if final_status else "queued",
        idempotency_key=payload.idempotency_key,
        duplicate_reused=False,
        task_id=task_id,
        message="Email scan accepted for processing.",
    )


@router.get("/{scan_id}/status", response_model=AsyncScanStatusResponse)
async def get_async_scan_status(
    scan_id: str,
    task_id: str | None = Query(default=None, max_length=128),
) -> AsyncScanStatusResponse:
    status_obj = unified_scan_store.get_status(scan_id)
    known_task_id = task_id or idempotency_cache.get(f"task:{scan_id}")
    if status_obj is None and not known_task_id:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' was not found.")
    if status_obj and status_obj.status in {"completed", "failed"}:
        return status_obj

    if known_task_id:
        try:
            task_state, task_value = await run_in_threadpool(_celery_task_snapshot, str(known_task_id))
        except Exception:
            # Preserve the API process's queued state if Redis/Celery state is temporarily unavailable.
            return status_obj or AsyncScanStatusResponse(
                scan_id=scan_id, status="queued", progress_percent=5, current_stage="queued",
                updated_at=datetime.now(timezone.utc),
            )
        now = datetime.now(timezone.utc)
        if task_state == "SUCCESS" and isinstance(task_value, dict):
            try:
                result = UnifiedScanResponse.model_validate(task_value)
                if result.scan_id != scan_id:
                    raise ValueError("scan ID mismatch")
                unified_scan_store.save_result(result)
                status_obj = AsyncScanStatusResponse(
                    scan_id=scan_id, status="completed", progress_percent=100,
                    current_stage="completed",
                    completed_stages=["ai_analysis", "domain_verification", "url_scan", "attachment_scan", "risk_scoring"],
                    updated_at=now,
                )
                unified_scan_store.save_status(status_obj)
                return status_obj
            except (ValueError, TypeError):
                task_state = "FAILURE"
        if task_state in {"FAILURE", "REVOKED"}:
            status_obj = AsyncScanStatusResponse(
                scan_id=scan_id, status="failed", progress_percent=100,
                current_stage="failed", error="Background scan failed. Retry the scan.", updated_at=now,
            )
            unified_scan_store.save_status(status_obj)
            return status_obj
        if task_state in {"STARTED", "RETRY", "PROGRESS"}:
            status_obj = AsyncScanStatusResponse(
                scan_id=scan_id, status="in_progress", progress_percent=25,
                current_stage="running_detectors", completed_stages=[], updated_at=now,
            )
            unified_scan_store.save_status(status_obj)
            return status_obj
        if status_obj is None:
            status_obj = AsyncScanStatusResponse(
                scan_id=scan_id, status="queued", progress_percent=5,
                current_stage="queued", updated_at=now,
            )
            unified_scan_store.save_status(status_obj)
    if status_obj is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' was not found.")
    return status_obj


@router.get("/{scan_id}/result", response_model=UnifiedScanResponse)
async def get_async_scan_result(scan_id: str) -> UnifiedScanResponse:
    return get_unified_scan(scan_id)


@router.post("", response_model=UnifiedScanResponse)
async def scan_email_unified(payload: UnifiedScanRequest) -> UnifiedScanResponse:
    return await run_unified_scan(payload)


@router.get("/{scan_id}", response_model=UnifiedScanResponse)
async def get_scan_by_id(scan_id: str) -> UnifiedScanResponse:
    return get_unified_scan(scan_id)


@router.get("/{scan_id}/explanation", response_model=ScanExplanationResponse)
async def get_scan_explanation(scan_id: str) -> ScanExplanationResponse:
    return get_unified_scan_explanation(scan_id)
