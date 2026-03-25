import re

EMAIL_PHISHING_KEYWORDS = [
    "verify your account", "unusual sign-in", "suspended", "click here",
    "update your information", "confirm your identity", "limited time",
    "act now", "your account has been", "security alert", "unauthorized",
    "we have detected", "immediate action", "reset your password",
    "dear customer", "dear user", "billing information", "credit card",
    "social security", "bank account", "wire transfer", "won a prize"
]

URGENCY_PHRASES = [
    "within 24 hours", "within 48 hours", "immediately", "urgent",
    "action required", "response needed", "final notice", "last warning"
]


def analyze_email(body: str, subject: str) -> dict:
    body = body or ""
    subject = subject or ""
    full_text = (subject + " " + body).lower()
    score = 0

    found_kw = [k for k in EMAIL_PHISHING_KEYWORDS if k in full_text]
    score += len(found_kw) * 8

    urgency = [p for p in URGENCY_PHRASES if p in full_text]
    score += len(urgency) * 6

    urls = re.findall(r"https?://\S+", body)
    score += min(len(urls) * 3, 15)

    generic_greeting = bool(re.search(r"dear (customer|user|client|member|sir|madam)", full_text, re.I))
    if generic_greeting:
        score += 10

    exclamation = body.count("!")
    if exclamation >= 3:
        score += 5

    email_score = min(score / 80.0, 1.0)

    return {
        "email_phishing_score": round(email_score, 4),
        "raw_score": score,
        "email_analysis": {
            "phishing_keywords_found": found_kw,
            "urgency_phrases": urgency,
            "urls_in_body": urls,
            "generic_greeting": generic_greeting,
            "exclamation_count": exclamation,
        },
        "risk_level": "high" if email_score > 0.5 else "medium" if email_score > 0.25 else "low",
    }
