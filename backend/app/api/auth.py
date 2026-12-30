import hashlib
import hmac

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.database.session import get_session
from app.models.gmail_connection import GmailConnection
from app.models.intelligence import ScanHistory, UserReport
from app.security.auth_rbac import (
    AuthenticatedPrincipal,
    create_signed_token,
    log_security_event,
    require_admin,
    require_authenticated_user,
    verify_signed_token,
)

router = APIRouter(tags=["auth"])


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(min_length=10)


class TokenPairResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class MeResponse(BaseModel):
    user_id: str
    role: str


class AccountDeletionResponse(BaseModel):
    deleted: bool
    gmail_connections_removed: int
    user_reports_removed: int
    scan_history_removed: int
    note: str = (
        "Private account data and user-linked histories were deleted. "
        "Shared anonymized scam indicators remain unaffected."
    )


def _hash_user_id(user_id: str) -> str:
    secret = settings.secret_key.get_secret_value().encode("utf-8")
    return hmac.new(secret, user_id.encode("utf-8"), hashlib.sha256).hexdigest()


@router.post("/auth/token/refresh", response_model=TokenPairResponse)
async def refresh_access_token(payload: RefreshTokenRequest) -> TokenPairResponse:
    claims = verify_signed_token(payload.refresh_token, expected_type="refresh")
    user_id = claims["sub"]
    role = claims["role"]
    new_access = create_signed_token(user_id=user_id, role=role, token_type="access")
    new_refresh = create_signed_token(user_id=user_id, role=role, token_type="refresh")
    log_security_event("token_refreshed", user_id=user_id, role=role)
    return TokenPairResponse(access_token=new_access, refresh_token=new_refresh)


@router.get("/auth/me", response_model=MeResponse)
async def get_me(principal: AuthenticatedPrincipal = Depends(require_authenticated_user)) -> MeResponse:
    return MeResponse(user_id=principal.user_id, role=principal.role)


@router.get("/admin/ping")
async def admin_ping(_: AuthenticatedPrincipal = Depends(require_admin)) -> dict[str, str]:
    return {"status": "ok", "scope": "admin"}


@router.delete("/account/data", response_model=AccountDeletionResponse)
async def delete_account_data(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
    session: AsyncSession = Depends(get_session),
) -> AccountDeletionResponse:
    user_hash = _hash_user_id(principal.user_id)
    r_gmail = await session.execute(delete(GmailConnection).where(GmailConnection.user_id == principal.user_id))
    r_reports = await session.execute(delete(UserReport).where(UserReport.user_id_hash == user_hash))
    r_history = await session.execute(delete(ScanHistory).where(ScanHistory.user_id_hash == user_hash))
    await session.commit()

    log_security_event(
        "account_data_deleted",
        user_id=principal.user_id,
        gmail_removed=int(r_gmail.rowcount or 0),
        reports_removed=int(r_reports.rowcount or 0),
        history_removed=int(r_history.rowcount or 0),
    )
    return AccountDeletionResponse(
        deleted=True,
        gmail_connections_removed=int(r_gmail.rowcount or 0),
        user_reports_removed=int(r_reports.rowcount or 0),
        scan_history_removed=int(r_history.rowcount or 0),
    )
