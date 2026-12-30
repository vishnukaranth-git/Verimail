import asyncio
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
from fastapi import HTTPException, status
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.core.config import settings
from app.repositories.gmail_connections import GmailConnectionRepository
from app.schemas.gmail import GmailConnectResponse
from app.security.gmail_tokens import encrypt_token

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
SCOPES = ("openid", "email", GMAIL_READONLY_SCOPE)
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"


def _oauth_config() -> tuple[str, str, str]:
    client_id = settings.google_client_id
    client_secret = settings.google_client_secret.get_secret_value() if settings.google_client_secret else None
    redirect_uri = settings.google_redirect_uri
    if not client_id or not client_secret or not redirect_uri:
        raise HTTPException(status_code=503, detail="Gmail integration is not configured")
    return client_id, client_secret, redirect_uri


def _state_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(settings.secret_key.get_secret_value(), salt="verimail-gmail-oauth-v1")


def user_from_oauth_state(state: str) -> str:
    try:
        state_data = _state_serializer().loads(state, max_age=600)
    except (BadSignature, SignatureExpired) as exc:
        raise HTTPException(status_code=400, detail="OAuth state is invalid or expired") from exc
    user_id = state_data.get("sub") if isinstance(state_data, dict) else None
    if not user_id:
        raise HTTPException(status_code=400, detail="OAuth state is invalid or expired")
    return str(user_id)


async def connect_gmail(
    *, user_id: str, repository: GmailConnectionRepository, authorization_code: str | None, state: str | None,
) -> GmailConnectResponse:
    client_id, client_secret, redirect_uri = _oauth_config()
    if authorization_code is None:
        signed_state = _state_serializer().dumps({"sub": user_id})
        query = urlencode({
            "client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code",
            "scope": " ".join(SCOPES), "access_type": "offline", "include_granted_scopes": "true",
            "prompt": "select_account", "state": signed_state,
        })
        return GmailConnectResponse(connected=False, authorization_url=f"{AUTH_URL}?{query}")

    if not state:
        raise HTTPException(status_code=400, detail="OAuth state is required")
    if user_from_oauth_state(state) != user_id:
        raise HTTPException(status_code=400, detail="OAuth state does not match the signed-in user")

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.post(TOKEN_URL, data={
                "code": authorization_code, "client_id": client_id, "client_secret": client_secret,
                "redirect_uri": redirect_uri, "grant_type": "authorization_code",
            })
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail="Google OAuth service is unavailable") from exc
    if response.status_code != 200:
        raise HTTPException(status_code=400, detail="Google authorization code could not be exchanged")
    try:
        tokens = response.json()
    except ValueError as exc:
        raise HTTPException(status_code=502, detail="Google OAuth returned an invalid response") from exc
    granted = set(str(tokens.get("scope", "")).split())
    if GMAIL_READONLY_SCOPE not in granted or not tokens.get("access_token"):
        raise HTTPException(status_code=403, detail="Google did not grant the required read-only Gmail access")
    identity_token = tokens.get("id_token")
    if not identity_token:
        raise HTTPException(status_code=400, detail="Google did not return a verified account identity")
    try:
        claims = await asyncio.to_thread(id_token.verify_oauth2_token, identity_token, GoogleRequest(), client_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Google account identity could not be verified") from exc
    if claims.get("sub") != user_id or claims.get("email_verified") is not True:
        raise HTTPException(status_code=403, detail="The Gmail account must match the signed-in user")

    expires_at = datetime.now(timezone.utc) + timedelta(seconds=max(1, int(tokens.get("expires_in", 3600))))
    await repository.save(
        user_id=user_id,
        access_token_encrypted=encrypt_token(tokens["access_token"]),
        refresh_token_encrypted=encrypt_token(tokens["refresh_token"]) if tokens.get("refresh_token") else None,
        token_expires_at=expires_at,
        granted_scopes=" ".join(sorted(granted)),
    )
    return GmailConnectResponse(connected=True)
