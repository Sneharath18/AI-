import re
import math
import asyncio
from typing import Dict, List, Optional, Tuple, Any
from datetime import datetime
from urllib.parse import urlparse, parse_qs
from loguru import logger
import tldextract
from Levenshtein import distance as levenshtein_distance
import httpx
from bs4 import BeautifulSoup

from backend.utils.url_utils import (
    parse_url, extract_domain, count_subdomains, has_ip_in_url,
    calculate_entropy, expand_url, get_ssl_certificate_info, hash_ip
)
from backend.config import settings

# Top-500 brands for typosquat detection
TOP_BRANDS = [
    "paypal", "amazon", "microsoft", "apple", "google", "facebook", "twitter",
    "linkedin", "dropbox", "github", "netflix", "spotify", "adobe", "slack",
    "zoom", "whatsapp", "telegram", "instagram", "pinterest", "reddit",
    "yahoo", "gmail", "outlook", "hotmail", "lastpass", "dashlane",
    "1password", "bitwarden", "okta", "duo", "twilio", "stripe", "square",
    "visa", "mastercard", "amex", "discover", "payoneer", "wise", "revolut",
    "n26", "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc",
    "barclays", "santander", "deutsche", "ubs", "jpmorgan", "goldman",
    "morgan", "merill", "fidelity", "vanguard", "schwab", "etrade"
]

# High-risk TLDs
HIGH_RISK_TLDS = {
    'xyz': 0.9, 'tk': 0.85, 'ml': 0.85, 'ga': 0.85, 'cf': 0.85, 'gq': 0.85,
    'click': 0.75, 'download': 0.75, 'date': 0.7, 'date': 0.7, 'webcam': 0.75,
    'accountant': 0.7, 'work': 0.65, 'business': 0.6, 'info': 0.55, 'top': 0.5
}

# Suspicious keywords
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm", "bank",
    "paypal", "apple", "microsoft", "urgent", "action", "alert", "click",
    "validate", "authentication", "password", "reset", "reactivate"
]


class FeatureExtractor:
    def __init__(self):
        self.suspicious_keywords = SUSPICIOUS_KEYWORDS
        self.top_brands = TOP_BRANDS
        self.high_risk_tlds = HIGH_RISK_TLDS

    async def extract_url_features(self, url: str) -> Dict[str, Any]:
        """Extract all 41 URL features"""
        features = {}
        parsed = parse_url(url)

        if not parsed:
            return features

        hostname = parsed.get('hostname', '')
        path = parsed.get('path', '')
        query = parsed.get('query', '')
        full_url = url

        # 1. URL Length
        features['url_length'] = len(full_url)

        # 2. Domain Length
        features['domain_length'] = len(hostname)

        # 3. Has IP Address
        features['has_ip_address'] = has_ip_in_url(hostname)

        # 4. URL Entropy
        features['url_entropy'] = calculate_entropy(full_url)

        # 5. Digit Ratio
        digits = sum(1 for c in full_url if c.isdigit())
        features['digit_ratio'] = digits / len(full_url) if full_url else 0

        # 6. Special Char Ratio
        special_chars = sum(1 for c in full_url if c in '@-_~%')
        features['special_char_ratio'] = special_chars / \
            len(full_url) if full_url else 0

        # 7. Dot Count
        features['dot_count'] = full_url.count('.')

        # 8. Slash Count
        features['slash_count'] = full_url.count('/')

        # 9. Subdomain Count
        features['subdomain_count'] = count_subdomains(hostname)

        # 10. TLD
        tld_obj = tldextract.extract(hostname)
        features['tld'] = tld_obj.suffix

        # 11. TLD Risk Score
        features['tld_risk_score'] = self.high_risk_tlds.get(
            features['tld'], 0.1)

        # 12. Has HTTPS
        features['has_https'] = parsed.get('scheme') == 'https'

        # 13-14. Has Port
        port = parsed.get('port')
        features['has_port'] = port is not None
        features['port_number'] = port

        # 15. Path Depth
        features['path_depth'] = path.count('/')

        # 16. Query Param Count
        features['query_param_count'] = len(parse_qs(query))

        # 17. Fragment Present
        features['fragment_present'] = bool(parsed.get('fragment'))

        # 18. URL Token Count
        tokens = re.findall(r'[a-zA-Z0-9]+', full_url)
        features['url_token_count'] = len(tokens)

        # 19-20. Brand Analysis
        path_query = path + query
        features['brand_in_path'] = any(
            brand in path_query.lower() for brand in self.top_brands)

        # Typosquat Detection
        domain_name = tld_obj.domain
        typosquat_matches = []
        for brand in self.top_brands:
            dist = levenshtein_distance(domain_name.lower(), brand.lower())
            if dist <= 2:
                typosquat_matches.append((brand, dist, domain_name))

        if typosquat_matches:
            typosquat_matches.sort(key=lambda x: x[1])
            brand, dist, orig = typosquat_matches[0]
            features['typosquat_distance'] = dist
            features['typosquat_match'] = {
                'brand': brand,
                'distance': dist,
                'original': orig
            }
        else:
            features['typosquat_distance'] = None
            features['typosquat_match'] = None

        # 21. Suspicious Keywords
        keywords_found = [
            kw for kw in self.suspicious_keywords if kw in full_url.lower()]
        features['suspicious_keywords'] = keywords_found

        # 22. Has @ Symbol
        features['has_at_symbol'] = '@' in full_url

        # 23. Has Double Slash
        features['has_double_slash'] = '//' in path

        # 24. Has Hex Encoding
        features['has_hex_encoding'] = bool(
            re.search(r'%[0-9A-Fa-f]{2}', full_url))

        # 25. Redirects
        try:
            final_url, redirect_count = await expand_url(url)
            features['redirects_count'] = redirect_count
            features['final_url'] = final_url
        except Exception as e:
            logger.warning(f"Redirect follow error: {e}")
            features['redirects_count'] = 0
            features['final_url'] = url

        # 26-35. Domain & WHOIS Info
        domain_age = await self._get_domain_age(hostname)
        features['domain_age_days'] = domain_age
        if domain_age is not None:
            features['domain_creation_date'] = (
                datetime.utcnow() - __import__('datetime').timedelta(days=domain_age)
            ).isoformat()

        whois_info = await self._get_whois_info(hostname)
        features.update(whois_info)

        # SSL Certificate Info
        ssl_info = await get_ssl_certificate_info(hostname)
        features['ssl_valid'] = ssl_info['valid']
        features['ssl_self_signed'] = ssl_info['self_signed']
        features['ssl_issuer'] = ssl_info['issuer']
        features['ssl_days_remaining'] = ssl_info['days_remaining']
        features['ssl_wildcard'] = ssl_info['wildcard']

        # 37-41. Page Content
        page_info = await self._get_page_info(url)
        features.update(page_info)

        # Additional fields
        features['risk_level'] = self._calculate_risk_level(features)

        return features

    async def _get_domain_age(self, hostname: str) -> Optional[int]:
        """Get domain age in days using WHOIS"""
        try:
            import whois
            domain = tldextract.extract(hostname).registered_domain
            if not domain:
                return None

            w = whois.whois(domain)
            if w.creation_date:
                if isinstance(w.creation_date, list):
                    creation_date = w.creation_date[0]
                else:
                    creation_date = w.creation_date

                age_days = (datetime.utcnow() -
                            creation_date.replace(tzinfo=None)).days
                return max(0, age_days)
        except Exception as e:
            logger.debug(f"WHOIS lookup failed for {hostname}: {e}")

        return None

    async def _get_whois_info(self, hostname: str) -> Dict[str, Any]:
        """Get WHOIS information"""
        info = {
            'domain_expiry_days': None,
            'registrar': None,
            'whois_privacy_masked': False,
            'whois_registrar': None
        }

        try:
            import whois
            domain = tldextract.extract(hostname).registered_domain
            if not domain:
                return info

            w = whois.whois(domain)

            # Expiry date
            if w.expiration_date:
                if isinstance(w.expiration_date, list):
                    expiry_date = w.expiration_date[0]
                else:
                    expiry_date = w.expiration_date

                days_left = (expiry_date.replace(
                    tzinfo=None) - datetime.utcnow()).days
                info['domain_expiry_days'] = max(0, days_left)

            # Registrar
            registrar = w.registrar or "Unknown"
            info['registrar'] = str(registrar)
            info['whois_registrar'] = str(registrar)

            # Privacy check
            info['whois_privacy_masked'] = any(
                x in str(w).lower() for x in ['privacy', 'private', 'redacted', 'masked']
            )

        except Exception as e:
            logger.debug(f"WHOIS info error for {hostname}: {e}")

        return info

    async def _get_page_info(self, url: str) -> Dict[str, Any]:
        """Get page content information"""
        info = {
            'favicon_url': None,
            'page_title': None,
            'forms_count': 0,
            'password_fields': 0,
            'external_resource_domains': 0
        }

        try:
            async with httpx.AsyncClient(timeout=5.0, verify=False) as client:
                response = await client.get(url, follow_redirects=True)
                html = response.text
                soup = BeautifulSoup(html, 'html.parser')

                # Title
                title_tag = soup.find('title')
                info['page_title'] = title_tag.text if title_tag else None

                # Favicon
                favicon = soup.find('link', rel='icon')
                if favicon and favicon.get('href'):
                    info['favicon_url'] = favicon.get('href')

                # Forms
                info['forms_count'] = len(soup.find_all('form'))

                # Password fields
                info['password_fields'] = len(
                    soup.find_all('input', {'type': 'password'}))

                # External resources
                external_domains = set()
                for tag in soup.find_all(['script', 'link', 'img']):
                    src = tag.get('src') or tag.get('href')
                    if src:
                        domain = extract_domain(src)
                        if domain:
                            external_domains.add(domain)

                info['external_resource_domains'] = len(external_domains)

        except Exception as e:
            logger.debug(f"Page info error: {e}")

        return info

    async def extract_hyperlink_features(self, url: str) -> Dict[str, Any]:
        """Extract 10 hyperlink features"""
        features = {
            'internal_links': 0,
            'external_links': 0,
            'empty_anchors': 0,
            'internal_links_ratio': 0.0,
            'external_links_ratio': 0.0,
            'null_links_count': 0,
            'cross_domain_resource_count': 0,
            'iframe_count': 0,
            'meta_redirect_present': False,
            'favicon_brand_similarity': None,
            'cross_domain': False,
            'cross_domain_count': 0,
            'login_forms_found': 0,
            'risk_level': 'low'
        }

        try:
            async with httpx.AsyncClient(timeout=5.0, verify=False) as client:
                response = await client.get(url, follow_redirects=True)
                html = response.text
                soup = BeautifulSoup(html, 'html.parser')

                source_domain = extract_domain(url)

                # Count links
                links = soup.find_all('a')
                for link in links:
                    href = link.get('href')

                    if not href:
                        features['null_links_count'] += 1
                    elif href in ['#', '']:
                        features['empty_anchors'] += 1
                    else:
                        target_domain = extract_domain(href)
                        if target_domain == source_domain or target_domain is None:
                            features['internal_links'] += 1
                        else:
                            features['external_links'] += 1
                            if target_domain != source_domain:
                                features['cross_domain'] = True
                                features['cross_domain_count'] = len(set(
                                    extract_domain(link.get('href'))
                                    for link in links if link.get('href')
                                    and extract_domain(link.get('href')) != source_domain
                                ))

                # Calculate ratios
                total_links = features['internal_links'] + \
                    features['external_links']
                if total_links > 0:
                    features['internal_links_ratio'] = features['internal_links'] / total_links
                    features['external_links_ratio'] = features['external_links'] / total_links

                # IFrames
                features['iframe_count'] = len(soup.find_all('iframe'))

                # Meta redirect
                meta_refresh = soup.find(
                    'meta', attrs={'http-equiv': 'refresh'})
                features['meta_redirect_present'] = meta_refresh is not None

                # Cross-domain resources
                cross_domain_resources = set()
                for tag in soup.find_all(['script', 'link', 'img']):
                    src_url = tag.get('src') or tag.get('href')
                    if src_url:
                        res_domain = extract_domain(src_url)
                        if res_domain and res_domain != source_domain:
                            cross_domain_resources.add(res_domain)
                features['cross_domain_resource_count'] = len(
                    cross_domain_resources)

                # Login forms
                for form in soup.find_all('form'):
                    action = form.get('action', '').lower()
                    if 'login' in action or 'auth' in action or 'signin' in action:
                        features['login_forms_found'] += 1
                        # Check for password fields in form
                        if form.find('input', {'type': 'password'}):
                            features['login_forms_found'] += 1

                # Risk level
                features['risk_level'] = self._assess_hyperlink_risk(features)

        except Exception as e:
            logger.debug(f"Hyperlink extraction error: {e}")

        return features

    def _calculate_risk_level(self, features: Dict[str, Any]) -> str:
        """Calculate overall risk level from features"""
        risk_score = 0

        if features.get('has_ip_address'):
            risk_score += 3
        if features.get('typosquat_match'):
            risk_score += 2
        if not features.get('ssl_valid'):
            risk_score += 2
        if features.get('ssl_self_signed'):
            risk_score += 2
        if features.get('redirects_count', 0) > 3:
            risk_score += 1
        if features.get('subdomain_count', 0) > 3:
            risk_score += 1
        if features.get('domain_age_days') is not None and features['domain_age_days'] < 7:
            risk_score += 2
        if features.get('tld_risk_score', 0) > 0.7:
            risk_score += 1
        if features.get('has_at_symbol'):
            risk_score += 2
        if len(features.get('suspicious_keywords', [])) > 2:
            risk_score += 1

        if risk_score >= 7:
            return 'high'
        elif risk_score >= 4:
            return 'medium'
        else:
            return 'low'

    def _assess_hyperlink_risk(self, features: Dict[str, Any]) -> str:
        """Assess hyperlink-based risk level"""
        risk_score = 0

        if features.get('empty_anchors', 0) > 3:
            risk_score += 1
        if features.get('cross_domain'):
            risk_score += 1
        if features.get('cross_domain_count', 0) > 5:
            risk_score += 1
        if features.get('iframe_count', 0) > 2:
            risk_score += 1
        if features.get('meta_redirect_present'):
            risk_score += 1
        if features.get('cross_domain_resource_count', 0) > 10:
            risk_score += 1
        if features.get('login_forms_found', 0) > 1:
            risk_score += 1

        if risk_score >= 3:
            return 'high'
        elif risk_score >= 1:
            return 'medium'
        else:
            return 'low'


# Global instance
feature_extractor = FeatureExtractor()
