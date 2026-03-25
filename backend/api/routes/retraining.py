from fastapi import APIRouter
from loguru import logger

from backend.config import settings
from backend.core.retraining_scheduler import retraining_scheduler

router = APIRouter(prefix="/api", tags=["retraining"])


@router.post("/retraining/run")
async def run_retraining_once():
    try:
        result = await retraining_scheduler.run_once()
        return {
            "status": "ok",
            "message": "Retraining completed",
            "retraining_enabled": settings.retraining_enabled,
            "result": result,
        }
    except Exception as exc:
        logger.warning(f"Manual retraining failed: {exc}")
        return {
            "status": "error",
            "message": "Retraining failed",
            "retraining_enabled": settings.retraining_enabled,
            "error": str(exc),
        }
