import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()


@dataclass
class Settings:
    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    phishtank_api_key: str = os.getenv("PHISHTANK_API_KEY", "")
    google_safe_browsing_api_key: str = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")
    urlhaus_api: str = os.getenv("URLHAUS_API", "https://urlhaus-api.abuse.ch/v1/url/")
    openphish_feed_url: str = os.getenv("OPENPHISH_FEED", "https://openphish.com/feed.txt")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./phishguard.db")
    redis_url: str = os.getenv("REDIS_URL", "redis://localhost:6379")
    cors_origins: str = os.getenv("CORS_ORIGINS", "*")
    port: int = int(os.getenv("PORT", "8000"))
    debug: bool = os.getenv("DEBUG", "true").lower() in ("1", "true", "yes")
    model_path: str = os.getenv("MODEL_PATH", "./backend/models/saved/")
    cache_ttl: int = int(os.getenv("CACHE_TTL", "60"))
    rate_limit_per_minute: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "30"))
    max_url_length: int = int(os.getenv("MAX_URL_LENGTH", "2048"))
    threat_intel_timeout: float = float(os.getenv("THREAT_INTEL_TIMEOUT", "5"))
    whois_timeout: int = int(os.getenv("WHOIS_TIMEOUT", "10"))
    retraining_enabled: bool = os.getenv("RETRAINING_ENABLED", "false").lower() in ("1", "true", "yes")
    retraining_interval_hours: int = int(os.getenv("RETRAINING_INTERVAL_HOURS", "24"))
    retraining_max_urls: int = int(os.getenv("RETRAINING_MAX_URLS", "2000"))
    retraining_balance_strategy: str = os.getenv("RETRAINING_BALANCE_STRATEGY", "smote")
    openphish_feed: str = os.getenv("OPENPHISH_FEED", "https://openphish.com/feed.txt")
    phishtank_feed: str = os.getenv("PHISHTANK_FEED", "https://data.phishtank.com/data/online-valid.csv")
    kaggle_phishing_csv: str = os.getenv("KAGGLE_PHISHING_CSV", "")
    kaggle_dataset: str = os.getenv("KAGGLE_DATASET", "")
    uci_sms_url: str = os.getenv(
        "UCI_SMS_URL",
        "https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip",
    )
    enron_email_csv: str = os.getenv("ENRON_EMAIL_CSV", "")


settings = Settings()
