from fastapi import APIRouter
from loguru import logger

from backend.models.db import get_dashboard_stats
from backend.models.schemas import DashboardStats

router = APIRouter(prefix="/api", tags=["dashboard"])


@router.get("/dashboard/stats")
async def dashboard_stats() -> DashboardStats:
    try:
        data = get_dashboard_stats()
        return DashboardStats(**data)
    except Exception as exc:
        logger.warning(f"dashboard_stats fallback: {exc}")
        return DashboardStats(
            scans_today=0,
            phishing_detected=0,
            suspicious_flagged=0,
            safe_cleared=0,
            avg_response_ms=0.0,
            false_positive_rate=0.0,
            accuracy=0.0,
            weekly_volume=[],
            top_brands=[],
            recent_threats=[],
            live_feed=[],
            retraining={
                "last_status": "unknown",
                "last_run_at": None,
                "last_rows": 0,
                "last_duration_ms": 0,
                "runs_last_7d": 0,
                "success_rate_last_7d": 0.0,
                "class_balance_before": {"positive": 0, "negative": 0},
                "class_balance_after": {"positive": 0, "negative": 0},
            },
        )
