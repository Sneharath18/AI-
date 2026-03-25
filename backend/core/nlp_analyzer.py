import numpy as np
from typing import Dict, List, Optional, Tuple
from loguru import logger
import re

try:
    from transformers import pipeline
except Exception:
    pipeline = None

from backend.core.feature_extractor import TOP_BRANDS


class NLPAnalyzer:
    def __init__(self):
        self.classifier = None
        self.initialize()
        self.urgency_phrases = [
            "urgent", "immediate", "action required", "verify now",
            "confirm identity", "suspicious activity", "unusual activity",
            "update payment", "reactivate", "expired", "limited time",
            "act now", "click here", "verify account", "confirm password"
        ]

    def initialize(self):
        """Initialize DistilBERT classifier"""
        try:
            if pipeline is None:
                raise ImportError("transformers is not installed")
            logger.info("Loading DistilBERT pipeline...")
            self.classifier = pipeline(
                "zero-shot-classification",
                model="facebook/bart-large-mnli",
                device=-1  # Use CPU, set to 0 for GPU
            )
            logger.info("NLP pipeline initialized")
        except Exception as e:
            logger.warning(
                f"NLP initialization error: {e}. Using fallback rule-based analysis.")
            self.classifier = None

    async def analyze_email(self, subject: str, body: str) -> Dict[str, any]:
        """Analyze email for phishing indicators"""
        result = {
            'nlp_score': 0.5,
            'detected_patterns': [],
            'impersonated_brand': None,
            'urgency_detected': False,
            'credential_request': False,
            'confidence': 0.5
        }

        try:
            text = f"{subject} {body}".lower()

            # Detect urgency phrases
            for phrase in self.urgency_phrases:
                if phrase in text:
                    result['detected_patterns'].append(phrase)
                    result['urgency_detected'] = True

            # Detect brand impersonation
            for brand in TOP_BRANDS[:30]:  # Check top brands
                if brand in text:
                    result['impersonated_brand'] = brand
                    result['detected_patterns'].append(f"brand_{brand}")
                    break

            # Detect credential requests
            cred_keywords = ["password", "pin",
                             "credit card", "ssn", "verify", "confirm"]
            for keyword in cred_keywords:
                if keyword in text:
                    result['credential_request'] = True
                    result['detected_patterns'].append(f"cred_{keyword}")

            # Use BERT if available
            if self.classifier:
                try:
                    # Truncate text if too long
                    text_short = text[:512]

                    classification = self.classifier(
                        text_short,
                        candidate_labels=["phishing email",
                                          "legitimate email", "suspicious email"],
                        multi_class=False
                    )

                    # Extract phishing score
                    scores = {label: score for label, score in zip(
                        classification['labels'],
                        classification['scores']
                    )}
                    result['nlp_score'] = scores.get("phishing email", 0.5)
                    result['confidence'] = max(classification['scores'])

                except Exception as e:
                    logger.debug(f"BERT classification error: {e}")
                    # Fallback to rule-based scoring
                    result['nlp_score'] = self._rule_based_score(text)
            else:
                # Rule-based scoring
                result['nlp_score'] = self._rule_based_score(text)

        except Exception as e:
            logger.error(f"Email analysis error: {e}")
            result['nlp_score'] = 0.5

        return result

    async def analyze_sms(self, sender: str, body: str) -> Dict[str, any]:
        """Analyze SMS for phishing indicators"""
        result = {
            'nlp_score': 0.5,
            'detected_patterns': [],
            'impersonated_brand': None,
            'urgency_detected': False,
            'credential_request': False,
            'confidence': 0.5
        }

        try:
            text = f"{sender} {body}".lower()

            # SMS typically shorter, check for common patterns
            for phrase in self.urgency_phrases:
                if phrase in text:
                    result['detected_patterns'].append(phrase)
                    result['urgency_detected'] = True

            # Brand detection
            for brand in TOP_BRANDS[:30]:
                if brand in text:
                    result['impersonated_brand'] = brand
                    result['detected_patterns'].append(f"brand_{brand}")
                    break

            # Credential requests
            cred_keywords = ["password", "pin", "code",
                             "verify", "confirm", "click", "link"]
            for keyword in cred_keywords:
                if keyword in text:
                    result['credential_request'] = True
                    result['detected_patterns'].append(f"cred_{keyword}")

            # URL in SMS
            if re.search(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', text):
                result['detected_patterns'].append('url_present')

            # Rule-based scoring for SMS
            result['nlp_score'] = self._rule_based_score(text)
            result['confidence'] = 0.7 if result['urgency_detected'] else 0.5

        except Exception as e:
            logger.error(f"SMS analysis error: {e}")
            result['nlp_score'] = 0.5

        return result

    def _rule_based_score(self, text: str) -> float:
        """Simple rule-based phishing score"""
        score = 0.2  # Base score

        # Urgency indicators
        urgency_count = sum(
            1 for phrase in self.urgency_phrases if phrase in text)
        score += min(0.3, urgency_count * 0.1)

        # Credential requests
        if any(kw in text for kw in ["password", "pin", "credit card", "ssn"]):
            score += 0.2

        # Suspicious URLs
        if re.search(r'bit\.ly|short\.link|tinyurl|http://|suspicious|phishing', text):
            score += 0.2

        # Brand impersonation
        brand_matches = sum(1 for brand in TOP_BRANDS[:20] if brand in text)
        score += min(0.2, brand_matches * 0.1)

        return min(1.0, score)


# Global instance
nlp_analyzer = NLPAnalyzer()


async def analyze_email_async(subject: str, body: str) -> Dict[str, any]:
    """Async wrapper for email analysis"""
    return await nlp_analyzer.analyze_email(subject, body)


async def analyze_sms_async(sender: str, body: str) -> Dict[str, any]:
    """Async wrapper for SMS analysis"""
    return await nlp_analyzer.analyze_sms(sender, body)
