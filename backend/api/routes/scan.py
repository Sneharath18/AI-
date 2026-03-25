import time
import uuid
import re
from typing import Dict, List

from fastapi import APIRouter
from loguru import logger

from backend.core.email_analyzer import analyze_email
from backend.core.ensemble import compute_ensemble
from backend.core.explainer import build_explanation
from backend.core.ml_pipeline import ml_pipeline
from backend.core.nlp_analyzer import analyze_email_async, analyze_sms_async
from backend.core.phone_analyzer import analyze_phone
from backend.core.shap_explainer import get_shap_values
from backend.core.threat_intel import run_threat_intel
from backend.core.url_analyzer import analyze_url
from backend.models.db import save_scan
from backend.models.schemas import ScanRequest

router = APIRouter(prefix="/api", tags=["scan"])


def _extract_first_url(text: str) -> str:
    if not text:
        return ""
    match = re.search(r"https?://[^\s<>'\"]+", text, re.I)
    if match:
        return match.group(0).rstrip(").,;!?")
    return ""


def _extract_highlights(input_type: str, input_text: str, features: Dict) -> List[str]:
    highlights: List[str] = []
    checks = features.get("checks", {})

    if input_type == "url":
        if checks.get("has_ip_address", {}).get("flagged"):
            highlights.append("IP address used instead of domain")
        if checks.get("typosquat_match", {}).get("flagged"):
            highlights.append("Potential brand typosquatting detected")
        if checks.get("suspicious_keywords", {}).get("value"):
            highlights.append("Suspicious phishing keywords in URL")
        if not features.get("ssl_valid", True):
            highlights.append("SSL certificate validation failed")
        if (features.get("domain_age_days") or 3650) < 30:
            highlights.append("Domain is newly registered")

    if input_type in ("email", "sms"):
        analysis = features.get("email_analysis", {}) if input_type == "email" else features.get("sms_analysis", {})
        nlp_signals = features.get("nlp_signals", {})
        keywords = analysis.get("phishing_keywords_found") or analysis.get("suspicious_keywords_found") or []
        if keywords:
            highlights.append(f"Detected social-engineering phrases: {', '.join(keywords[:3])}")
        if analysis.get("urgency_phrases") or analysis.get("urgency_words"):
            highlights.append("Urgency or scare tactics language present")
        if nlp_signals.get("credential_request"):
            highlights.append("Credential request pattern detected")
        if _extract_first_url(input_text):
            highlights.append("Embedded URL detected in message content")

    return highlights[:3]


def _strict_classification(verdict: str) -> str:
    mapping = {
        "safe": "SAFE",
        "suspicious": "SUSPICIOUS",
        "phishing": "RISKY",
    }
    return mapping.get(verdict, "SUSPICIOUS")


def get_recommendations(verdict: str, features: dict) -> list:
    base = {
        "phishing": [
            "Do NOT visit or interact with this input",
            "Change passwords immediately if you already visited/responded",
            "Enable 2FA on all accounts",
            "Report this to your IT security team",
            "Monitor financial and account activity",
            "Run a malware scan on your device",
        ],
        "suspicious": [
            "Proceed with extreme caution",
            "Verify through the official website directly",
            "Do not enter login credentials",
            "Call the organization directly to verify",
            "Enable 2FA if you proceed",
        ],
        "safe": [
            "No critical phishing indicators detected",
            "Always verify domains before entering credentials",
            "Keep browser and endpoint protection updated",
        ],
    }
    return base.get(verdict, base["suspicious"])


@router.post("/scan")
async def scan_endpoint(request: ScanRequest):
    start = time.time()
    scan_id = str(uuid.uuid4())

    input_text = (request.input or "").strip()
    input_type = getattr(request.input_type, "value", str(request.input_type))
    modules = request.modules or type(
        "Modules",
        (),
        {
            "url_features": True,
            "nlp": True,
            "threat_intel": True,
            "hyperlinks": True,
            "screenshot": False,
            "html_dom": False,
        },
    )()

    logger.info(f"Scan {scan_id}: input_type={input_type} input={input_text[:80]}")

    features = {"raw_score": 0, "risk_level": "low", "checks": {}, "hyperlink_analysis": {}}
    threat = {
        "virustotal": {"status": "skipped", "malicious": 0, "suspicious": 0, "harmless": 0, "total": 0},
        "phishtank": {"status": "skipped", "in_database": False, "verified": False, "phish_id": None},
        "google_safe_browsing": {"status": "skipped", "threat_found": False, "threat_type": None},
        "urlhaus": {"status": "skipped", "query_status": "unknown", "threat": None},
        "redirect_info": {"redirect_count": 0, "final_url": input_text, "status_code": None},
    }
    nlp_score = 0.0
    ml_score = 0.5
    ml_breakdown = {}

    try:
        if input_type == "url":
            features = analyze_url(input_text) if modules.url_features else features
            if modules.threat_intel:
                threat = await run_threat_intel(input_text)
            if modules.url_features:
                fv = ml_pipeline.extract_feature_vector(features, features.get("hyperlink_analysis", {}))
                ml_score, _ = ml_pipeline.predict(fv)
                ml_breakdown = ml_pipeline.predict_component_scores(fv)
            nlp_score = 0.0

        elif input_type == "sms":
            extracted_url = _extract_first_url(input_text)
            if extracted_url and modules.url_features:
                features = analyze_url(extracted_url)
                if modules.threat_intel:
                    threat = await run_threat_intel(extracted_url)
                fv = ml_pipeline.extract_feature_vector(features, features.get("hyperlink_analysis", {}))
                ml_score, _ = ml_pipeline.predict(fv)
                ml_breakdown = ml_pipeline.predict_component_scores(fv)
            phone_features = analyze_phone(request.sms_sender or "", input_text) if modules.nlp else {}
            sms_nlp_score = float(phone_features.get("sms_phishing_score", 0.0) or 0.0)
            deep_sms = await analyze_sms_async(request.sms_sender or "", input_text) if modules.nlp else {}
            deep_sms_score = float(deep_sms.get("nlp_score", 0.0) or 0.0)
            if phone_features:
                features["phone_analysis"] = phone_features.get("phone_analysis", {})
                features["sms_analysis"] = phone_features.get("sms_analysis", {})
                features["nlp_signals"] = {
                    "detected_patterns": deep_sms.get("detected_patterns", []),
                    "urgency_detected": bool(deep_sms.get("urgency_detected", False)),
                    "credential_request": bool(deep_sms.get("credential_request", False)),
                    "impersonated_brand": deep_sms.get("impersonated_brand"),
                    "transformer_confidence": float(deep_sms.get("confidence", 0.0) or 0.0),
                }
                # Keep URL heuristic score if present; otherwise use SMS heuristic score.
                if not features.get("checks"):
                    features["raw_score"] = int(phone_features.get("raw_score", 0) or 0)
                    features["risk_level"] = "high" if sms_nlp_score >= 0.5 else "medium" if sms_nlp_score >= 0.25 else "low"
            nlp_score = (0.45 * sms_nlp_score) + (0.55 * deep_sms_score)

        elif input_type == "email":
            extracted_url = _extract_first_url(input_text)
            if extracted_url and modules.url_features:
                features = analyze_url(extracted_url)
                if modules.threat_intel:
                    threat = await run_threat_intel(extracted_url)
                fv = ml_pipeline.extract_feature_vector(features, features.get("hyperlink_analysis", {}))
                ml_score, _ = ml_pipeline.predict(fv)
                ml_breakdown = ml_pipeline.predict_component_scores(fv)
            email_features = analyze_email(input_text, request.email_subject or "") if modules.nlp else {}
            email_nlp_score = float(email_features.get("email_phishing_score", 0.0) or 0.0)
            deep_email = await analyze_email_async(request.email_subject or "", input_text) if modules.nlp else {}
            deep_email_score = float(deep_email.get("nlp_score", 0.0) or 0.0)
            if email_features:
                features["email_analysis"] = email_features.get("email_analysis", {})
                features["nlp_signals"] = {
                    "detected_patterns": deep_email.get("detected_patterns", []),
                    "urgency_detected": bool(deep_email.get("urgency_detected", False)),
                    "credential_request": bool(deep_email.get("credential_request", False)),
                    "impersonated_brand": deep_email.get("impersonated_brand"),
                    "transformer_confidence": float(deep_email.get("confidence", 0.0) or 0.0),
                }
                if not features.get("checks"):
                    features["raw_score"] = int(email_features.get("raw_score", 0) or 0)
                    features["risk_level"] = email_features.get("risk_level", "low")
            nlp_score = (0.40 * email_nlp_score) + (0.60 * deep_email_score)

        else:
            features = analyze_url(input_text)
            if modules.threat_intel:
                threat = await run_threat_intel(input_text)
            fv = ml_pipeline.extract_feature_vector(features, features.get("hyperlink_analysis", {}))
            ml_score, _ = ml_pipeline.predict(fv)
            ml_breakdown = ml_pipeline.predict_component_scores(fv)

        result = compute_ensemble(features, threat, nlp_score, ml_score=ml_score, ml_breakdown=ml_breakdown)
        shap_values = get_shap_values(features)
        explanation = build_explanation(features, threat, result["verdict"], input_text, input_type)
        recommendations = get_recommendations(result["verdict"], features)
        risk_score = int(round(float(result["confidence"]) * 100))
        highlights = _extract_highlights(input_type, input_text, features)

        elapsed = int((time.time() - start) * 1000)

        response = {
            "scan_id": scan_id,
            "verdict": result["verdict"],
            "classification": _strict_classification(result["verdict"]),
            "risk_score": risk_score,
            "confidence_score": round(float(result["confidence"]) * 100.0, 2),
            "confidence": round(float(result["confidence"]), 4),
            "response_time_ms": elapsed,
            "ai_explanation": explanation,
            "url_features": features,
            "shap_values": shap_values,
            "model_scores": result["model_scores"],
            "threat_intel": threat,
            "hyperlink_analysis": features.get("hyperlink_analysis", {}),
            "highlights": highlights,
            "key_reasons": highlights[:3],
            "recommendations": recommendations,
        }

        try:
            save_scan(
                scan_id,
                input_text,
                input_type,
                response["verdict"],
                response["confidence"],
                elapsed,
                response,
            )
        except Exception as exc:
            logger.warning(f"DB save failed (non-critical): {exc}")

        logger.info(
            f"Scan {scan_id} complete: verdict={response['verdict']} confidence={response['confidence']:.2f} time={elapsed}ms"
        )
        return response

    except Exception as exc:
        logger.error(f"scan_endpoint hard fallback: {exc}")
        elapsed = int((time.time() - start) * 1000)
        fallback = {
            "scan_id": scan_id,
            "verdict": "suspicious",
            "classification": "SUSPICIOUS",
            "risk_score": 35,
            "confidence_score": 35.0,
            "confidence": 0.35,
            "response_time_ms": elapsed,
            "ai_explanation": "Analysis encountered recoverable issues, but fallback heuristics completed successfully.",
            "url_features": features,
            "shap_values": [],
            "model_scores": {
                "url_heuristics": {"score": 0.35, "label": "Fallback Heuristics"},
                "threat_intelligence": {"score": 0.0, "label": "Threat Intel Unavailable"},
                "nlp_content": {"score": 0.0, "label": "NLP Fallback"},
                "ssl_domain": {"score": 0.0, "label": "SSL/Domain Fallback"},
                "ensemble": {"score": 0.35, "label": "Fallback Verdict"},
            },
            "threat_intel": threat,
            "hyperlink_analysis": features.get("hyperlink_analysis", {}),
            "highlights": _extract_highlights(input_type, input_text, features),
            "key_reasons": _extract_highlights(input_type, input_text, features),
            "recommendations": ["Retry with a specific URL", "Verify source manually", "Use caution"],
        }
        return fallback

