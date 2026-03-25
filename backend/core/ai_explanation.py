from typing import Dict, Any, List
from loguru import logger

class AIExplainer:
    def generate_explanation(self, scan_result: Dict[str, Any]) -> str:
        """Generate plain-language explanation from scan results"""
        try:
            verdict = scan_result.get('verdict', 'unknown')
            url_features = scan_result.get('url_features', {})
            threat_intel = scan_result.get('threat_intel', {})
            
            explanation_parts = []
            
            if verdict == 'phishing':
                explanation_parts.append(self._explain_phishing(url_features, threat_intel))
            elif verdict == 'suspicious':
                explanation_parts.append(self._explain_suspicious(url_features, threat_intel))
            else:
                explanation_parts.append(self._explain_safe(url_features, threat_intel))
            
            return ' '.join(filter(None, explanation_parts))
        
        except Exception as e:
            logger.error(f"Explanation generation error: {e}")
            return "Scan analysis complete."
    
    def _explain_phishing(self, url_features: Dict[str, Any],
                         threat_intel: Dict[str, Any]) -> str:
        """Generate phishing explanation"""
        reasons = []
        
        # Domain age
        domain_age = url_features.get('domain_age_days')
        if domain_age is not None and domain_age < 7:
            reasons.append(f"This domain is only {domain_age} days old")
        elif domain_age is not None and domain_age < 30:
            reasons.append(f"This domain was registered recently ({domain_age} days ago)")
        
        # Typosquat
        typosquat = url_features.get('typosquat_match')
        if typosquat:
            brand = typosquat.get('brand', 'N/A')
            distance = typosquat.get('distance', 0)
            reasons.append(f"Uses a typosquat of {brand} (Levenshtein distance: {distance})")
        
        # SSL
        if not url_features.get('ssl_valid'):
            if url_features.get('ssl_self_signed'):
                reasons.append("Uses a self-signed SSL certificate instead of a trusted certificate")
            else:
                reasons.append("SSL certificate is invalid or missing")
        
        # IP address
        if url_features.get('has_ip_address'):
            reasons.append("Uses an IP address in the hostname instead of a domain name")
        
        # Redirects
        redirects = url_features.get('redirects_count', 0)
        if redirects > 3:
            reasons.append(f"Contains a redirect chain with {redirects} hops")
        
        # VirusTotal
        vt = threat_intel.get('virustotal')
        if vt and vt.get('flagged'):
            reasons.append(f"{vt.get('flagged', 0)} of {vt.get('total_engines', 87)} VirusTotal engines flagged it as malicious")
        
        # PhishTank
        pt = threat_intel.get('phishtank')
        if pt and pt.get('in_database'):
            reasons.append("Listed in the PhishTank phishing database")
        
        # Subdomains
        subdomains = url_features.get('subdomain_count', 0)
        if subdomains > 3:
            reasons.append(f"Contains {subdomains} subdomains (suspicious level of nesting)")
        
        # Build output
        if reasons:
            explanation = ". ".join(reasons) + ". "
            explanation += "Multiple indicators confirm this is a phishing URL. Do not visit or interact with it."
        else:
            explanation = "This URL exhibits multiple phishing characteristics."
        
        return explanation
    
    def _explain_suspicious(self, url_features: Dict[str, Any],
                           threat_intel: Dict[str, Any]) -> str:
        """Generate suspicious explanation"""
        reasons = []
        
        # Moderate risk indicators
        domain_age = url_features.get('domain_age_days')
        if domain_age is not None and domain_age < 90:
            reasons.append(f"Domain is relatively new ({domain_age} days old)")
        
        redirects = url_features.get('redirects_count', 0)
        if redirects > 1:
            reasons.append(f"Contains {redirects} redirects")
        
        if url_features.get('forms_count', 0) > 1:
            reasons.append("Contains multiple forms (unusual for most websites)")
        
        keywords = url_features.get('suspicious_keywords', [])
        if keywords:
            reason_str = ", ".join(keywords[:3])
            reasons.append(f"Contains suspicious keywords: {reason_str}")
        
        # TLD risk
        tld_risk = url_features.get('tld_risk_score', 0)
        if tld_risk > 0.7:
            tld = url_features.get('tld', '').upper()
            reasons.append(f"Uses {tld}, a high-risk top-level domain")
        
        if reasons:
            explanation = ". ".join(reasons) + ". "
            explanation += "Some indicators require manual verification. Exercise caution before proceeding."
        else:
            explanation = "This URL has some characteristics that warrant caution."
        
        return explanation
    
    def _explain_safe(self, url_features: Dict[str, Any],
                     threat_intel: Dict[str, Any]) -> str:
        """Generate safe explanation"""
        reasons = []
        
        # Positive indicators
        domain_age = url_features.get('domain_age_days')
        if domain_age is not None and domain_age > 365:
            years = domain_age // 365
            reasons.append(f"Domain has been registered for {years}+ years")
        
        if url_features.get('ssl_valid'):
            reasons.append("SSL certificate is valid and trusted")
        
        # No threats
        vt = threat_intel.get('virustotal')
        if vt and vt.get('status') == 'clean':
            reasons.append("VirusTotal scan came back clean")
        
        pt = threat_intel.get('phishtank')
        if pt and not pt.get('in_database'):
            reasons.append("Not listed in known phishing databases")
        
        if url_features.get('whois_privacy_masked'):
            reasons.append("Has standard privacy protection on WHOIS record")
        
        if reasons:
            explanation = ". ".join(reasons) + ". "
            explanation += "No major phishing indicators were detected. This appears to be a legitimate URL."
        else:
            explanation = "This URL appears to be legitimate with no major phishing indicators."
        
        return explanation

# Global instance
ai_explainer = AIExplainer()

async def generate_explanation(scan_result: Dict[str, Any]) -> str:
    """Async wrapper for explanation generation"""
    return ai_explainer.generate_explanation(scan_result)
