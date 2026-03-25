from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class InputType(str, Enum):
    url = "url"
    email = "email"
    sms = "sms"


class ModulesConfig(BaseModel):
    url_features: bool = True
    nlp: bool = True
    threat_intel: bool = True
    hyperlinks: bool = True
    screenshot: bool = False
    html_dom: bool = False


class ScanRequest(BaseModel):
    input: str = Field(..., min_length=1, max_length=4096)
    input_type: InputType = InputType.url
    email_subject: Optional[str] = None
    sms_sender: Optional[str] = None
    modules: Optional[ModulesConfig] = None

    @field_validator("input")
    @classmethod
    def input_not_empty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Input cannot be empty")
        return v


class DashboardStats(BaseModel):
    scans_today: int
    phishing_detected: int
    suspicious_flagged: int
    safe_cleared: int
    avg_response_ms: float
    false_positive_rate: float
    accuracy: float
    weekly_volume: List[Dict[str, Any]] = []
    top_brands: List[Dict[str, Any]] = []
    recent_threats: List[Dict[str, Any]] = []
    live_feed: List[Dict[str, Any]] = []
    retraining: Dict[str, Any] = {}
