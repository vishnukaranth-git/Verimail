from fastapi import APIRouter

from app.schemas.urls import UrlAnalyzeRequest, UrlScanResponse
from app.services.url_scan import analyze_urls, get_url_scan_result

router = APIRouter(prefix="/urls", tags=["urls"])


@router.post("/analyze", response_model=UrlScanResponse)
async def post_analyze_urls(payload: UrlAnalyzeRequest) -> UrlScanResponse:
    return await analyze_urls(payload)


@router.get("/{scan_id}/result", response_model=UrlScanResponse)
async def get_scan_result(scan_id: str) -> UrlScanResponse:
    return get_url_scan_result(scan_id)
