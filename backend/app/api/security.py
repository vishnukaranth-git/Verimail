from fastapi import APIRouter, Query

from app.schemas.security import (
    DomainCheckRequest,
    EmailSecurityAnalysisRequest,
    SecurityAnalysisResponse,
)
from app.services.security_verification import analyze_domain, analyze_email_security

router = APIRouter(prefix="/security", tags=["security"])


@router.post("/analyze-email", response_model=SecurityAnalysisResponse)
async def post_analyze_email(payload: EmailSecurityAnalysisRequest) -> SecurityAnalysisResponse:
    return await analyze_email_security(payload)


@router.post("/check-domain", response_model=SecurityAnalysisResponse)
async def post_check_domain(payload: DomainCheckRequest) -> SecurityAnalysisResponse:
    return await analyze_domain(
        payload.domain,
        claimed_company=payload.claimed_company,
        check_dns=payload.check_dns,
        check_rdap=payload.check_rdap,
    )


@router.get("/domain/{domain}", response_model=SecurityAnalysisResponse)
async def get_domain_security(
    domain: str,
    claimed_company: str | None = Query(default=None, max_length=120),
    check_dns: bool = Query(default=True),
    check_rdap: bool = Query(default=True),
) -> SecurityAnalysisResponse:
    return await analyze_domain(
        domain,
        claimed_company=claimed_company,
        check_dns=check_dns,
        check_rdap=check_rdap,
    )
