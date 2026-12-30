from functools import lru_cache

from redis.asyncio import Redis, from_url

from app.core.config import settings


@lru_cache
def get_redis() -> Redis:
    return from_url(settings.redis_url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)


async def close_redis() -> None:
    await get_redis().aclose()
    get_redis.cache_clear()
