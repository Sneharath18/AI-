from __future__ import annotations

import asyncio
import time
from datetime import datetime
from typing import Dict, List

import pandas as pd
from loguru import logger

from backend.config import settings
from backend.core.data_ingestion import dataset_ingestion
from backend.core.ml_pipeline import FEATURE_NAMES, ml_pipeline
from backend.core.url_analyzer import analyze_url
from backend.models.db import save_retraining_run


class RetrainingScheduler:
    """Periodic retraining service for the phishing URL ML stack."""

    def __init__(self):
        self._task: asyncio.Task | None = None
        self._running = False

    async def start(self):
        if self._running or not settings.retraining_enabled:
            return
        self._running = True
        self._task = asyncio.create_task(self._run_loop(), name="retraining-scheduler")
        logger.info("Scheduled retraining service started")

    async def stop(self):
        self._running = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("Scheduled retraining service stopped")

    async def run_once(self) -> Dict[str, int]:
        start = time.time()
        urls = await dataset_ingestion.ingest_url_datasets()
        await dataset_ingestion.ingest_text_datasets()

        if urls.empty:
            logger.warning("Retraining skipped: no URL dataset rows available")
            save_retraining_run(
                status="skipped",
                rows_total=0,
                features_count=len(FEATURE_NAMES),
                positives_before=0,
                negatives_before=0,
                positives_after=0,
                negatives_after=0,
                duration_ms=int((time.time() - start) * 1000),
                details={"reason": "empty_url_dataset"},
            )
            return {"rows": 0, "features": 0}

        feature_rows: List[Dict] = []
        labels: List[int] = []

        for _, row in urls.iterrows():
            label = int(row.get("label", 1) or 1)
            features = analyze_url(str(row["url"]))
            feature_row = {name: self._to_numeric(features.get(name, 0.0)) for name in FEATURE_NAMES}
            feature_rows.append(feature_row)
            labels.append(label)

        X = pd.DataFrame(feature_rows)
        y = pd.Series(labels, name="label")

        train_df = X.copy()
        train_df["label"] = y
        counts_before = train_df["label"].value_counts().to_dict()
        train_df = dataset_ingestion.balance_binary_dataset(train_df, label_col="label")

        if train_df.empty:
            logger.warning("Retraining skipped: balancing produced empty dataset")
            save_retraining_run(
                status="skipped",
                rows_total=0,
                features_count=len(FEATURE_NAMES),
                positives_before=int(counts_before.get(1, 0)),
                negatives_before=int(counts_before.get(0, 0)),
                positives_after=0,
                negatives_after=0,
                duration_ms=int((time.time() - start) * 1000),
                details={"reason": "empty_after_balancing"},
            )
            return {"rows": 0, "features": 0}

        y_balanced = train_df["label"].astype(int)
        X_balanced = train_df.drop(columns=["label"])
        counts_after = y_balanced.value_counts().to_dict()

        ml_pipeline.train_from_dataframe(X_balanced, y_balanced)
        duration_ms = int((time.time() - start) * 1000)
        save_retraining_run(
            status="success",
            rows_total=len(train_df),
            features_count=X_balanced.shape[1],
            positives_before=int(counts_before.get(1, 0)),
            negatives_before=int(counts_before.get(0, 0)),
            positives_after=int(counts_after.get(1, 0)),
            negatives_after=int(counts_after.get(0, 0)),
            duration_ms=duration_ms,
            details={
                "interval_hours": int(settings.retraining_interval_hours),
                "balance_strategy": settings.retraining_balance_strategy,
            },
        )
        logger.info(
            "Retraining completed",
            rows=len(train_df),
            timestamp=datetime.utcnow().isoformat(),
        )
        return {"rows": len(train_df), "features": X_balanced.shape[1], "duration_ms": duration_ms}

    async def _run_loop(self):
        interval = max(1, int(settings.retraining_interval_hours)) * 3600
        while self._running:
            try:
                await self.run_once()
            except Exception as exc:
                logger.warning(f"Scheduled retraining failed: {exc}")
            await asyncio.sleep(interval)

    def _to_numeric(self, value) -> float:
        if isinstance(value, bool):
            return 1.0 if value else 0.0
        if value is None:
            return 0.0
        try:
            return float(value)
        except Exception:
            return 0.0


retraining_scheduler = RetrainingScheduler()
