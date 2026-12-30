from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.gmail_connection import GmailConnection


class GmailConnectionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get(self, user_id: str) -> GmailConnection | None:
        return await self.session.get(GmailConnection, user_id)

    async def save(
        self, *, user_id: str, access_token_encrypted: str, refresh_token_encrypted: str | None,
        token_expires_at: datetime, granted_scopes: str,
    ) -> GmailConnection:
        connection = await self.get(user_id)
        if connection is None:
            connection = GmailConnection(user_id=user_id, access_token_encrypted=access_token_encrypted,
                                         refresh_token_encrypted=refresh_token_encrypted,
                                         token_expires_at=token_expires_at, granted_scopes=granted_scopes)
            self.session.add(connection)
        else:
            connection.access_token_encrypted = access_token_encrypted
            connection.refresh_token_encrypted = refresh_token_encrypted or connection.refresh_token_encrypted
            connection.token_expires_at = token_expires_at
            connection.granted_scopes = granted_scopes
        await self.session.commit()
        await self.session.refresh(connection)
        return connection
