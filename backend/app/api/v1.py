from fastapi import APIRouter

from app.api.health import router as health_router
from app.api.gmail import router as gmail_router
from app.api.ai import router as ai_router
from app.api.security import router as security_router
from app.api.attachments import router as attachments_router
from app.api.urls import router as urls_router
from app.api.intelligence import router as intelligence_router
from app.api.scan import router as scan_router
from app.api.auth import router as auth_router
from app.api.gmail_actions import router as gmail_actions_router

router = APIRouter()
router.include_router(health_router)
router.include_router(gmail_router)
router.include_router(gmail_actions_router)
router.include_router(ai_router)
router.include_router(security_router)
router.include_router(attachments_router)
router.include_router(urls_router)
router.include_router(intelligence_router)
router.include_router(scan_router)
router.include_router(auth_router)
