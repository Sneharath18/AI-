from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

import httpx
import pandas as pd
from loguru import logger
from sklearn.utils import resample

from backend.config import settings

DATA_DIR = Path("backend/data/ingested")
DATA_DIR.mkdir(parents=True, exist_ok=True)


class DatasetIngestion:
    """Ingests URL/SMS/email phishing datasets and produces balanced training sets."""

    def __init__(self):
        self.timeout = 12.0

    async def ingest_url_datasets(self) -> pd.DataFrame:
        frames: List[pd.DataFrame] = []

        kaggle_df = await self._load_kaggle_urls()
        if kaggle_df is not None and not kaggle_df.empty:
            frames.append(kaggle_df)

        phishtank_df = await self._load_phishtank_urls()
        if phishtank_df is not None and not phishtank_df.empty:
            frames.append(phishtank_df)

        openphish_df = await self._load_openphish_urls()
        if openphish_df is not None and not openphish_df.empty:
            frames.append(openphish_df)

        if not frames:
            return pd.DataFrame(columns=["url", "label", "source"])

        urls = pd.concat(frames, ignore_index=True)
        urls = self._clean_and_deduplicate(urls)

        max_urls = max(200, int(settings.retraining_max_urls))
        if len(urls) > max_urls:
            urls = urls.sample(n=max_urls, random_state=42)

        urls.to_csv(DATA_DIR / "url_training_set.csv", index=False)
        logger.info(f"Ingested URL samples: {len(urls)}")
        return urls

    async def ingest_text_datasets(self) -> Tuple[pd.DataFrame, pd.DataFrame]:
        sms_df = await self._load_uci_sms()
        email_df = await self._load_enron_emails()

        if sms_df is not None and not sms_df.empty:
            sms_df = sms_df.drop_duplicates(subset=["text"]).reset_index(drop=True)
            sms_df.to_csv(DATA_DIR / "sms_dataset.csv", index=False)

        if email_df is not None and not email_df.empty:
            email_df = email_df.drop_duplicates(subset=["text"]).reset_index(drop=True)
            email_df.to_csv(DATA_DIR / "email_dataset.csv", index=False)

        return (
            sms_df if sms_df is not None else pd.DataFrame(columns=["text", "label", "source"]),
            email_df if email_df is not None else pd.DataFrame(columns=["text", "label", "source"]),
        )

    def balance_binary_dataset(self, df: pd.DataFrame, label_col: str = "label") -> pd.DataFrame:
        if df.empty or label_col not in df.columns:
            return df

        counts = df[label_col].value_counts()
        if len(counts) < 2:
            return df

        strategy = (settings.retraining_balance_strategy or "smote").lower().strip()

        if strategy == "smote":
            try:
                from imblearn.over_sampling import SMOTE

                numeric_df = df.select_dtypes(include=["number"]).copy()
                non_numeric = [c for c in df.columns if c not in numeric_df.columns and c != label_col]
                if not numeric_df.empty and label_col in numeric_df.columns:
                    X = numeric_df.drop(columns=[label_col])
                    y = numeric_df[label_col]
                    smote = SMOTE(random_state=42)
                    X_res, y_res = smote.fit_resample(X, y)
                    out = pd.DataFrame(X_res, columns=X.columns)
                    out[label_col] = y_res
                    for col in non_numeric:
                        out[col] = ""
                    logger.info("Applied SMOTE balancing")
                    return out
            except Exception as exc:
                logger.warning(f"SMOTE unavailable or failed, using undersampling: {exc}")

        minority_label = counts.idxmin()
        majority_label = counts.idxmax()
        minority_df = df[df[label_col] == minority_label]
        majority_df = df[df[label_col] == majority_label]

        majority_down = resample(
            majority_df,
            replace=False,
            n_samples=len(minority_df),
            random_state=42,
        )
        balanced = pd.concat([minority_df, majority_down], ignore_index=True)
        balanced = balanced.sample(frac=1.0, random_state=42).reset_index(drop=True)
        logger.info(f"Applied undersampling balancing: {counts.to_dict()} -> {balanced[label_col].value_counts().to_dict()}")
        return balanced

    async def _load_openphish_urls(self) -> Optional[pd.DataFrame]:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(settings.openphish_feed)
                response.raise_for_status()
            urls = [line.strip() for line in response.text.splitlines() if line.strip()]
            return pd.DataFrame({"url": urls, "label": 1, "source": "openphish"})
        except Exception as exc:
            logger.warning(f"OpenPhish ingestion failed: {exc}")
            return None

    async def _load_phishtank_urls(self) -> Optional[pd.DataFrame]:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(settings.phishtank_feed)
                response.raise_for_status()
            df = pd.read_csv(io.StringIO(response.text))
            url_col = "url" if "url" in df.columns else None
            if url_col is None:
                return None
            out = pd.DataFrame({"url": df[url_col].astype(str), "label": 1, "source": "phishtank"})
            return out
        except Exception as exc:
            logger.warning(f"PhishTank ingestion failed: {exc}")
            return None

    async def _load_kaggle_urls(self) -> Optional[pd.DataFrame]:
        csv_path = Path(settings.kaggle_phishing_csv) if settings.kaggle_phishing_csv else None
        if csv_path and csv_path.exists():
            return self._load_kaggle_csv(csv_path)

        dataset_name = (settings.kaggle_dataset or "").strip()
        if not dataset_name:
            return None

        try:
            from kaggle.api.kaggle_api_extended import KaggleApi

            kaggle_dir = DATA_DIR / "kaggle"
            kaggle_dir.mkdir(parents=True, exist_ok=True)

            api = KaggleApi()
            api.authenticate()
            api.dataset_download_files(dataset_name, path=str(kaggle_dir), unzip=True, quiet=True)

            candidates = list(kaggle_dir.glob("*.csv"))
            for candidate in candidates:
                loaded = self._load_kaggle_csv(candidate)
                if loaded is not None and not loaded.empty:
                    return loaded
        except Exception as exc:
            logger.warning(f"Kaggle ingestion failed: {exc}")

        return None

    def _load_kaggle_csv(self, csv_path: Path) -> Optional[pd.DataFrame]:
        try:
            df = pd.read_csv(csv_path)
            url_col = self._find_column(df.columns, ["url", "link", "domain"])
            label_col = self._find_column(df.columns, ["label", "class", "result", "status", "type"])
            if not url_col:
                return None

            out = pd.DataFrame()
            out["url"] = df[url_col].astype(str)
            if label_col:
                out["label"] = df[label_col].apply(self._normalize_label)
            else:
                out["label"] = 1
            out["source"] = "kaggle"
            return out
        except Exception as exc:
            logger.warning(f"Failed to parse Kaggle CSV {csv_path}: {exc}")
            return None

    async def _load_uci_sms(self) -> Optional[pd.DataFrame]:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(settings.uci_sms_url)
                response.raise_for_status()

            with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
                with zf.open("SMSSpamCollection") as raw:
                    text = raw.read().decode("utf-8", errors="ignore")

            rows = []
            for line in text.splitlines():
                if "\t" not in line:
                    continue
                label, message = line.split("\t", 1)
                rows.append({"text": message.strip(), "label": 1 if label.lower() == "spam" else 0, "source": "uci_sms"})
            return pd.DataFrame(rows)
        except Exception as exc:
            logger.warning(f"UCI SMS ingestion failed: {exc}")
            return None

    async def _load_enron_emails(self) -> Optional[pd.DataFrame]:
        if not settings.enron_email_csv:
            return None

        csv_path = Path(settings.enron_email_csv)
        if not csv_path.exists():
            logger.warning(f"Enron CSV not found: {csv_path}")
            return None

        try:
            df = pd.read_csv(csv_path)
            text_col = self._find_column(df.columns, ["text", "body", "message", "content"])
            label_col = self._find_column(df.columns, ["label", "class", "target", "is_phishing"])
            if not text_col:
                return None

            out = pd.DataFrame()
            out["text"] = df[text_col].astype(str)
            out["label"] = df[label_col].apply(self._normalize_label) if label_col else 0
            out["source"] = "enron"
            return out
        except Exception as exc:
            logger.warning(f"Enron ingestion failed: {exc}")
            return None

    def _clean_and_deduplicate(self, df: pd.DataFrame) -> pd.DataFrame:
        cleaned = df.copy()
        cleaned["url"] = cleaned["url"].astype(str).str.strip()
        cleaned = cleaned[cleaned["url"].str.startswith(("http://", "https://"), na=False)]
        cleaned["label"] = cleaned["label"].apply(self._normalize_label)
        cleaned = cleaned.drop_duplicates(subset=["url"]).reset_index(drop=True)
        return cleaned

    def _find_column(self, columns, candidates: List[str]) -> Optional[str]:
        lower_map = {str(col).lower().strip(): col for col in columns}
        for candidate in candidates:
            if candidate in lower_map:
                return lower_map[candidate]
        return None

    def _normalize_label(self, value) -> int:
        if isinstance(value, (int, float)):
            return 1 if float(value) > 0 else 0
        text = str(value).strip().lower()
        if text in {"1", "spam", "phishing", "malicious", "true", "yes", "bad"}:
            return 1
        return 0


dataset_ingestion = DatasetIngestion()
