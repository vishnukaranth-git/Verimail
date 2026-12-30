from fastapi import APIRouter, Depends
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.session import get_session
from app.schemas.responses import HealthComponent, HealthResponse
from app.services.health import get_health
from app.utils.redis import get_redis

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def health_check(
    session: AsyncSession = Depends(get_session),
    redis: Redis = Depends(get_redis),
) -> HealthResponse:
    """Report application and backing service availability."""
    response = await get_health(session)
    await redis.ping()
    response.components["redis"] = HealthComponent(status="ok")
    return response
