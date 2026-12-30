import hmac

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.database.session import get_session
from app.schemas.intelligence import (
    AdminReviewRequest,
    AdminReviewResponse,
    DomainIntelligenceRegistryResponse,
    IntelligenceCheckResponse,
    IntelligenceStatisticsResponse,
    ReportCreateRequest,
    ReportSubmitResponse,
)
from app.services.intelligence_registry import (
    check_intelligence,
    get_domain_intelligence,
    get_intelligence_statistics,
    review_report,
    submit_report,
)

router = APIRouter(tags=["intelligence"])


def _verify_admin_key(x_admin_key: str | None = Header(default=None, alias="X-Admin-Key")) -> None:
    if settings.admin_api_key and settings.admin_api_key.get_secret_value().strip():
        expected = settings.admin_api_key.get_secret_value().strip()
        if not x_admin_key or not hmac.compare_digest(x_admin_key, expected):
            raise HTTPException(status_code=403, detail="Invalid or missing administrator API key.")


@router.post("/reports", response_model=ReportSubmitResponse, status_code=201)
async def create_report(
    payload: ReportCreateRequest,
    session: AsyncSession = Depends(get_session),
) -> ReportSubmitResponse:
    return await submit_report(session, payload)


@router.get("/intelligence/check", response_model=IntelligenceCheckResponse)
async def check_indicator_intelligence(
    email: str | None = Query(default=None, max_length=320),
    domain: str | None = Query(default=None, max_length=255),
    phone: str | None = Query(default=None, max_length=40),
    upi_id: str | None = Query(default=None, max_length=120),
    url: str | None = Query(default=None, max_length=1024),
    q: str | None = Query(default=None, max_length=255),
    indicator_type: str | None = Query(default=None, max_length=40),
    session: AsyncSession = Depends(get_session),
) -> IntelligenceCheckResponse:
    query_count = sum(1 for item in (email, domain, phone, upi_id, url, q) if item)
    if query_count == 0:
        raise HTTPException(
            status_code=422,
            detail="Provide at least one lookup parameter: email, domain, phone, upi_id, url, or q.",
        )
    indicators = await check_intelligence(
        session,
        email=email,
        domain=domain,
        phone=phone,
        upi_id=upi_id,
        url=url,
        q=q,
        indicator_type=indicator_type,
    )
    return IntelligenceCheckResponse(
        found=bool(indicators),
        query_count=query_count,
        indicators=indicators,
    )


@router.get("/intelligence/domain/{domain}", response_model=DomainIntelligenceRegistryResponse)
async def domain_intelligence_lookup(
    domain: str,
    session: AsyncSession = Depends(get_session),
) -> DomainIntelligenceRegistryResponse:
    return await get_domain_intelligence(session, domain)


@router.get("/intelligence/statistics", response_model=IntelligenceStatisticsResponse)
async def intelligence_statistics(
    session: AsyncSession = Depends(get_session),
) -> IntelligenceStatisticsResponse:
    return await get_intelligence_statistics(session)


@router.post("/admin/reports/{report_id}/review", response_model=AdminReviewResponse)
async def admin_review_report(
    report_id: str,
    payload: AdminReviewRequest,
    session: AsyncSession = Depends(get_session),
    _: None = Depends(_verify_admin_key),
) -> AdminReviewResponse:
    return await review_report(session, report_id, payload)
