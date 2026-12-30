import asyncio
from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token

from app.core.config import settings

bearer = HTTPBearer(auto_error=False)


async def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    if credentials is None or not settings.google_client_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="A valid Google sign-in token is required", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims: dict[str, Any] = await asyncio.to_thread(
            id_token.verify_oauth2_token,
            credentials.credentials,
            GoogleRequest(),
            settings.google_client_id,
        )
        subject = claims.get("sub")
        if not subject or claims.get("email_verified") is not True:
            raise ValueError("Identity is not verified")
        return str(subject)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired Google sign-in token", headers={"WWW-Authenticate": "Bearer"}) from exc
