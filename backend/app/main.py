from contextlib import asynccontextmanager
from collections.abc import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import router as v1_router
from app.core.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging
from app.database.session import close_database
from app.schemas.responses import HealthResponse
from app.security.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from app.utils.redis import close_redis

configure_logging()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    yield
    await close_redis()
    await close_database()


app = FastAPI(title=settings.app_name, version="0.1.0", debug=settings.debug, lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept", "Origin", "X-Request-ID", "X-Admin-Key"],
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware, max_requests=120, window_seconds=60)
register_exception_handlers(app)
app.include_router(v1_router, prefix=settings.api_v1_prefix)


@app.get("/", response_model=HealthResponse, tags=["root"])
async def root() -> HealthResponse:
    return HealthResponse(status="ok", app=settings.app_name, version=app.version)


@app.get("/health", response_model=HealthResponse, tags=["health"])
async def basic_health() -> HealthResponse:
    return HealthResponse(status="ok", app=settings.app_name, version=app.version)
