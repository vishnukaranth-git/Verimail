from fastapi import APIRouter, Depends
from fastapi import Query
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from app.database.session import get_session
from app.repositories.gmail_connections import GmailConnectionRepository
from app.schemas.gmail import EmailPreview, GmailConnectRequest, GmailConnectResponse, GmailStatusResponse, MessageRequest
from app.schemas.unified_scan import UnifiedScanResponse
from app.security.google_identity import get_current_user
from app.services.gmail_messages import fetch_message
from app.services.gmail_oauth import GMAIL_READONLY_SCOPE, connect_gmail, user_from_oauth_state
from app.services.gmail_pipeline import scan_gmail_message_unified

router = APIRouter(prefix="/gmail", tags=["gmail"])


@router.post("/connect", response_model=GmailConnectResponse)
async def gmail_connect(
    request: GmailConnectRequest,
    user_id: str = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> GmailConnectResponse:
    return await connect_gmail(
        user_id=user_id,
        repository=GmailConnectionRepository(session),
        authorization_code=request.authorization_code,
        state=request.state,
    )


@router.get("/connect/callback", response_model=GmailConnectResponse)
async def gmail_oauth_callback(
    code: str = Query(min_length=1),
    state: str = Query(min_length=1),
    session: AsyncSession = Depends(get_session),
) -> GmailConnectResponse:
    user_id = user_from_oauth_state(state)
    return await connect_gmail(
        user_id=user_id,
        repository=GmailConnectionRepository(session),
        authorization_code=code,
        state=state,
    )


@router.get("/status", response_model=GmailStatusResponse)
async def gmail_status(
    user_id: str = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> GmailStatusResponse:
    connection = await GmailConnectionRepository(session).get(user_id)
    if connection is None:
        return GmailStatusResponse(connected=False)
    return GmailStatusResponse(
        connected=GMAIL_READONLY_SCOPE in connection.granted_scopes.split(),
        scopes=connection.granted_scopes.split(),
        token_expires_at=connection.token_expires_at,
    )


@router.post("/messages/preview", response_model=EmailPreview)
async def gmail_message_preview(
    request: MessageRequest,
    user_id: str = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> EmailPreview:
    return await fetch_message(request.message_id, user_id=user_id, session=session)


@router.post("/messages/scan", response_model=UnifiedScanResponse)
async def gmail_message_scan(
    request: MessageRequest,
    user_id: str = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> UnifiedScanResponse:
    preview = await fetch_message(request.message_id, user_id=user_id, session=session)
    return await scan_gmail_message_unified(preview, user_id=user_id, session=session)


@router.get("/messages/{message_id}", response_model=EmailPreview)
async def gmail_message(
    message_id: str,
    user_id: str = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> EmailPreview:
    return await fetch_message(message_id, user_id=user_id, session=session)
