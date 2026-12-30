from fastapi import APIRouter, Depends, HTTPException
from starlette.concurrency import run_in_threadpool

from app.ml.inference import ModelManager, ModelUnavailableError, get_default_model_manager
from app.schemas.ai import AIAnalysisResponse, AIModelInfoResponse, EmailAnalysisRequest
from app.security.google_identity import get_current_user

router = APIRouter(prefix="/ai", tags=["ai"])


def get_model_manager() -> ModelManager:
    return get_default_model_manager()


async def _analyze(request: EmailAnalysisRequest, manager: ModelManager) -> AIAnalysisResponse:
    try:
        result = await run_in_threadpool(
            manager.analyze,
            request.combined_text,
            sender_email=request.sender_email,
            reply_to=request.reply_to,
            claimed_company=request.claimed_company,
        )
    except ModelUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return AIAnalysisResponse(**result.__dict__)


@router.post("/analyze", response_model=AIAnalysisResponse)
async def analyze_email(
    request: EmailAnalysisRequest,
    _user_id: str = Depends(get_current_user),
    manager: ModelManager = Depends(get_model_manager),
) -> AIAnalysisResponse:
    """Classify one email and return the model result with human-readable evidence."""
    return await _analyze(request, manager)


@router.post("/predict", response_model=AIAnalysisResponse)
async def predict_email(
    request: EmailAnalysisRequest,
    _user_id: str = Depends(get_current_user),
    manager: ModelManager = Depends(get_model_manager),
) -> AIAnalysisResponse:
    """Return the trained model's binary email classification and evidence."""
    return await _analyze(request, manager)


@router.get("/model-info", response_model=AIModelInfoResponse)
async def model_info(manager: ModelManager = Depends(get_model_manager)) -> AIModelInfoResponse:
    info = await run_in_threadpool(manager.info)
    return AIModelInfoResponse(**info)
