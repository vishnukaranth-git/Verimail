from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.schemas.responses import HealthComponent, HealthResponse


async def get_health(session: AsyncSession) -> HealthResponse:
    await session.execute(text("SELECT 1"))
    return HealthResponse(
        status="ok",
        app=settings.app_name,
        version="0.1.0",
        components={"database": HealthComponent(status="ok")},
    )
