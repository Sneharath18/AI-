import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from loguru import logger

from backend.api.routes import dashboard, history, retraining, scan
from backend.config import settings
from backend.core.retraining_scheduler import retraining_scheduler
from backend.models.db import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("PhishGuard AI backend starting...")
    init_db()
    logger.info("Database initialized")
    if settings.retraining_enabled:
        await retraining_scheduler.start()
    try:
        yield
    finally:
        if settings.retraining_enabled:
            await retraining_scheduler.stop()
        logger.info("Shutting down")


app = FastAPI(title="PhishGuard AI API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {exc}")
    return JSONResponse(
        status_code=200,
        content={
            "verdict": "unknown",
            "confidence": 0.0,
            "error": str(exc),
            "ai_explanation": "Analysis encountered an error. Please try again.",
            "url_features": {},
            "shap_values": [],
            "model_scores": {},
            "threat_intel": {},
            "hyperlink_analysis": {},
            "recommendations": ["Please try again with a different URL"],
        },
    )


@app.get("/health")
async def health_check():
    return {"status": "healthy", "database": "initialized"}


app.include_router(scan.router, prefix="")
app.include_router(dashboard.router, prefix="")
app.include_router(history.router, prefix="")
app.include_router(retraining.router, prefix="")

app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "backend.main:app",
        host="0.0.0.0",
        port=int(os.getenv("PORT", settings.port)),
        reload=True,
    )
