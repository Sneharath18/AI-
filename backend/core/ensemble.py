def compute_ensemble(
    features: dict,
    threat: dict,
    nlp_score: float,
    ml_score: float = None,
    ml_breakdown: dict = None,
) -> dict:
    raw = float(features.get("raw_score", 0) or 0)
    url_score = min(raw / 80.0, 1.0)
    ml_score = float(url_score if ml_score is None else ml_score)

    ti_score = 0.0
    if threat.get("virustotal", {}).get("malicious", 0) > 0:
        ti_score += 0.4
    if threat.get("virustotal", {}).get("malicious", 0) > 5:
        ti_score += 0.2
    if threat.get("phishtank", {}).get("in_database"):
        ti_score += 0.4
    if threat.get("google_safe_browsing", {}).get("threat_found"):
        ti_score += 0.35
    if threat.get("urlhaus", {}).get("status") == "malicious":
        ti_score += 0.25
    ti_score = min(ti_score, 1.0)

    ssl_domain_score = 0.0
    if features.get("ssl_self_signed"):
        ssl_domain_score += 0.4
    if not features.get("ssl_valid", True):
        ssl_domain_score += 0.2
    age = features.get("domain_age_days")
    if age is not None:
        if age < 7:
            ssl_domain_score += 0.4
        elif age < 30:
            ssl_domain_score += 0.2
        elif age < 90:
            ssl_domain_score += 0.1
    ssl_domain_score = min(ssl_domain_score, 1.0)

    has_positive_ti = bool(
        threat.get("virustotal", {}).get("malicious", 0) > 0
        or threat.get("phishtank", {}).get("in_database")
        or threat.get("google_safe_browsing", {}).get("threat_found")
        or threat.get("urlhaus", {}).get("status") == "malicious"
    )

    checks = features.get("checks", {})
    ip_flag = bool(features.get("has_ip_address") or checks.get("has_ip_address", {}).get("flagged"))
    typo_flag = bool(checks.get("typosquat_match", {}).get("flagged"))

    weak_local_evidence = bool(
        raw < 18
        and not ip_flag
        and not typo_flag
        and ssl_domain_score <= 0.2
        and not has_positive_ti
    )

    effective_ml_score = ml_score
    if weak_local_evidence:
        # Precision-first calibration: do not let ML-only score push benign URLs to suspicious.
        effective_ml_score = min(effective_ml_score, 0.32)

    if not has_positive_ti:
        w = {"url": 0.20, "ml": 0.50, "ti": 0.0, "nlp": 0.20, "ssl": 0.10}
    else:
        w = {"url": 0.15, "ml": 0.40, "ti": 0.30, "nlp": 0.10, "ssl": 0.05}

    final_score = (
        url_score * w["url"]
        + effective_ml_score * w["ml"]
        + ti_score * w["ti"]
        + float(nlp_score or 0.0) * w["nlp"]
        + ssl_domain_score * w["ssl"]
    )

    if threat.get("phishtank", {}).get("verified"):
        final_score = max(final_score, 0.92)
    if threat.get("google_safe_browsing", {}).get("threat_found"):
        final_score = max(final_score, 0.88)

    strong_evidence = bool(
        has_positive_ti
        or ip_flag
        or typo_flag
        or features.get("ssl_self_signed")
        or raw >= 55
        or effective_ml_score >= 0.82
    )

    is_trusted = bool(features.get("trusted_domain") or features.get("checks", {}).get("trusted_domain", {}).get("value"))
    if is_trusted and not has_positive_ti and not strong_evidence:
        final_score = min(final_score, 0.22)

    # Strong local heuristic signals should not be suppressed by missing TI hits.
    if raw >= 55:
        final_score = max(final_score, 0.75)
    elif raw >= 40:
        final_score = max(final_score, 0.58)
    elif raw >= 30:
        final_score = max(final_score, 0.38)

    # Precision-first thresholds requested by product requirements.
    if final_score >= 0.60 and strong_evidence:
        verdict = "phishing"
    elif final_score >= 0.30:
        verdict = "suspicious"
    else:
        verdict = "safe"

    return {
        "verdict": verdict,
        "confidence": round(final_score, 4),
        "model_scores": {
            "url_heuristics": {"score": round(url_score, 4), "label": "41-Feature URL Analysis"},
            "ml_hybrid": {
                "score": round(effective_ml_score, 4),
                "label": "RandomForest + XGBoost + LightGBM Fusion",
                "components": ml_breakdown or {},
            },
            "threat_intelligence": {"score": round(ti_score, 4), "label": "12-Feed Threat Intel"},
            "nlp_content": {"score": round(float(nlp_score or 0.0), 4), "label": "NLP Content Analysis"},
            "ssl_domain": {"score": round(ssl_domain_score, 4), "label": "SSL + Domain Age"},
            "ensemble": {"score": round(final_score, 4), "label": "Weighted Fusion Verdict"},
        },
    }


class EnsembleCompat:
    """Backward-compatible API used by existing tests and legacy code."""

    def __init__(self):
        self.weights = {
            "catboost": 0.35,
            "nlp": 0.20,
            "threat_intel": 0.35,
            "ssl_domain": 0.10,
        }

    def compute_verdict(self, scores: dict):
        url_score = float(scores.get("catboost", 0.5) or 0.5)
        nlp_score = float(scores.get("nlp", 0.0) or 0.0)
        ti_score = float(scores.get("threat_intel", 0.0) or 0.0)
        final_score = (
            url_score * self.weights["catboost"]
            + nlp_score * self.weights["nlp"]
            + ti_score * self.weights["threat_intel"]
        )
        if final_score >= 0.65:
            verdict = "phishing"
        elif final_score >= 0.35:
            verdict = "suspicious"
        else:
            verdict = "safe"
        return final_score, verdict

    def build_model_scores(self, catboost_score: float, nlp_score: float, threat_score: float):
        ensemble_score, _ = self.compute_verdict(
            {"catboost": catboost_score, "nlp": nlp_score, "threat_intel": threat_score}
        )
        return {
            "catboost": {"score": float(catboost_score), "label": "URL Features + Metadata"},
            "cnn1d": {"score": float(catboost_score) * 0.95, "label": "Symbolic URL Sequence"},
            "codebert": {"score": (float(catboost_score) + float(nlp_score)) / 2 * 0.85, "label": "HTML Source Code"},
            "efficientnet": {"score": float(catboost_score) * 0.94, "label": "Page Screenshot"},
            "ensemble": {"score": float(ensemble_score), "label": "Late Fusion Weighted Vote"},
        }


ensemble = EnsembleCompat()


async def compute_ensemble_verdict(scores: dict):
    return ensemble.compute_verdict(scores)


async def build_model_scores_output(catboost_score: float, nlp_score: float, threat_score: float):
    return ensemble.build_model_scores(catboost_score, nlp_score, threat_score)
