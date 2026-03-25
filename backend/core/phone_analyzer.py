import re

import phonenumbers
from loguru import logger
from phonenumbers import PhoneNumberType, carrier, geocoder, number_type

SMISHING_KEYWORDS = [
    "click", "link", "prize", "winner", "free", "claim", "urgent", "expire",
    "suspended", "verify", "confirm", "account", "bank", "password", "otp",
    "code", "limited", "offer", "win", "congratulations", "selected",
    "reward", "gift", "delivery", "package", "track", "unpaid", "invoice",
    "overdue", "security", "alert", "unusual", "locked", "blocked"
]


def analyze_phone(number: str, message: str) -> dict:
    result = {
        "sms_phishing_score": 0.0,
        "raw_score": 0,
        "phone_analysis": {},
        "sms_analysis": {},
    }

    try:
        score = 0
        phone_info = {}

        if number and len(number.strip()) > 5:
            try:
                parsed = phonenumbers.parse(number, None)
                nt = number_type(parsed)
                phone_info = {
                    "valid": phonenumbers.is_valid_number(parsed),
                    "country": geocoder.description_for_number(parsed, "en"),
                    "carrier": carrier.name_for_number(parsed, "en"),
                    "type": str(nt),
                    "is_mobile": nt in (PhoneNumberType.MOBILE, PhoneNumberType.FIXED_LINE_OR_MOBILE),
                }
                if not phone_info["valid"]:
                    score += 15
                if nt == PhoneNumberType.PREMIUM_RATE:
                    score += 25
            except Exception as exc:
                logger.debug(f"phone parse failed: {exc}")
                phone_info = {"valid": False, "error": "Could not parse number"}
                score += 10

        msg_lower = (message or "").lower()
        found_kw = [k for k in SMISHING_KEYWORDS if k in msg_lower]
        score += min(len(found_kw) * 5, 40)

        url_in_sms = bool(re.search(r"https?://\S+|www\.\S+|bit\.ly/\S+", message or "", re.I))
        if url_in_sms:
            score += 15

        urgency_words = ["immediately", "urgent", "asap", "now", "today", "hours", "minutes", "expire"]
        urgency_found = [w for w in urgency_words if w in msg_lower]
        if urgency_found:
            score += 10

        caps_words = len(re.findall(r"\b[A-Z]{3,}\b", message or ""))
        if caps_words >= 2:
            score += 8

        money_pattern = bool(re.search(r"[\$\£\€]\d+|(\d+)\s*(dollars|pounds|euros)", message or "", re.I))
        if money_pattern:
            score += 7

        sms_score = min(score / 80.0, 1.0)

        result.update(
            {
                "sms_phishing_score": round(sms_score, 4),
                "raw_score": score,
                "phone_analysis": phone_info,
                "sms_analysis": {
                    "suspicious_keywords_found": found_kw,
                    "url_present": url_in_sms,
                    "urgency_words": urgency_found,
                    "caps_word_count": caps_words,
                    "financial_mention": money_pattern,
                    "message_length": len(message or ""),
                },
            }
        )
    except Exception as exc:
        logger.error(f"Phone analysis error: {exc}")
        result["error"] = str(exc)

    return result
