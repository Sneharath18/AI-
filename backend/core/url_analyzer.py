import math
import re
import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

import tldextract
import whois
from Levenshtein import distance as levenshtein_distance
from loguru import logger

TOP_500_BRANDS = [
    "paypal", "google", "facebook", "apple", "microsoft", "amazon", "netflix",
    "instagram", "twitter", "linkedin", "bankofamerica", "chase", "wellsfargo",
    "citibank", "barclays", "hsbc", "santander", "dropbox", "github", "whatsapp",
    "youtube", "gmail", "outlook", "yahoo", "adobe", "ebay", "alibaba", "flipkart",
    "snapchat", "tiktok", "zoom", "slack", "salesforce", "spotify", "uber", "airbnb",
    "booking", "expedia", "steam", "playstation", "xbox", "nintendo", "fedex", "dhl",
    "ups", "usps", "irs", "hmrc", "rbc", "td", "bmo", "scotiabank", "commonwealth",
    "westpac", "anz", "nab", "icbc", "vodafone", "att", "verizon", "tmobile",
    "coinbase", "binance", "kraken", "metamask", "trustwallet", "ledger"
]

HIGH_RISK_TLDS = [
    ".xyz", ".tk", ".cf", ".ml", ".ga", ".gq", ".pw", ".top", ".click", ".link",
    ".work", ".date", ".loan", ".win", ".bid", ".stream", ".download", ".gdn",
    ".racing", ".review", ".trade", ".party", ".science", ".faith", ".country",
    ".cricket", ".ninja", ".accountant"
]

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm", "banking",
    "password", "credential", "suspend", "urgent", "alert", "click", "free",
    "winner", "prize", "claim", "limited", "expire", "validate", "signin",
    "security", "notification", "service", "support", "help", "recover",
    "unlock", "blocked", "unusual", "activity", "immediately", "action"
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "goo.gl", "buff.ly", "rb.gy",
    "cutt.ly", "short.io", "tiny.cc", "is.gd", "v.gd", "url.ie", "trib.al"
]

TRUSTED_DOMAINS = {
    "google.com", "youtube.com", "gmail.com", "microsoft.com", "office.com", "live.com",
    "outlook.com", "apple.com", "amazon.com", "aws.amazon.com", "github.com", "gitlab.com",
    "cloudflare.com", "paypal.com", "stripe.com", "linkedin.com", "facebook.com", "instagram.com",
    "whatsapp.com", "dropbox.com", "slack.com", "zoom.us", "netflix.com", "adobe.com", "openai.com",
    "bankofamerica.com", "chase.com", "wellsfargo.com", "citibank.com", "hsbc.com", "barclays.com",
}


def _is_trusted_domain(hostname: str, registered_domain: str) -> bool:
    host = (hostname or "").lower()
    reg = (registered_domain or "").lower()
    if not host and not reg:
        return False

    for d in TRUSTED_DOMAINS:
        if reg == d or host == d or host.endswith("." + d):
            return True
    return False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((f / len(s)) * math.log2(f / len(s)) for f in freq.values())


def _safe_check(checks: dict, key: str, func):
    try:
        checks[key] = func()
        return checks[key]
    except Exception as exc:
        logger.debug(f"check {key} failed: {exc}")
        checks[key] = {"value": None, "flagged": False, "detail": "Check unavailable"}
        return checks[key]


def analyze_url(raw_url: str) -> dict:
    result = {"raw_score": 0, "risk_level": "low", "checks": {}}

    if not isinstance(raw_url, str):
        raw_url = str(raw_url or "")
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url

    try:
        parsed = urlparse(raw_url)
        ext = tldextract.extract(raw_url)
        hostname = (parsed.netloc or parsed.path).split("@")[ -1].split(":")[0].lower()
        domain = ext.domain or hostname
        tld = "." + ext.suffix if ext.suffix else ""
        full_domain = ext.registered_domain or hostname
        path = parsed.path or "/"
        score = 0
        checks = {}
        trusted_domain = _is_trusted_domain(hostname, full_domain)

        checks["trusted_domain"] = {
            "value": trusted_domain,
            "flagged": False,
            "detail": "Known trusted domain" if trusted_domain else "Not in trusted domain list",
        }

        length = len(raw_url)

        c1 = _safe_check(checks, "url_length", lambda: {
            "value": length,
            "flagged": length > 54,
            "detail": f"{length} chars {'(suspicious >54)' if length > 54 else '(normal)'}"
        })
        if c1["flagged"]:
            score += 8

        ip_pattern = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
        has_ip = bool(ip_pattern.match(hostname))
        c2 = _safe_check(checks, "has_ip_address", lambda: {
            "value": has_ip,
            "flagged": has_ip,
            "detail": f"IP address {'detected: ' + hostname if has_ip else 'not present (normal)'}"
        })
        if c2["flagged"]:
            score += 15

        typo_brand = None
        typo_dist = 99
        for brand in TOP_500_BRANDS:
            d = levenshtein_distance(domain.lower(), brand)
            if 0 < d <= 2 and d < typo_dist:
                typo_dist = d
                typo_brand = brand
        typo_flag = typo_brand is not None
        _safe_check(checks, "typosquat_match", lambda: {
            "value": typo_brand,
            "flagged": typo_flag,
            "distance": typo_dist if typo_flag else None,
            "detail": f"Typosquat of '{typo_brand}' (dist={typo_dist})" if typo_flag else "No brand spoofing detected"
        })
        if typo_flag:
            score += 20

        risky_tld = tld in HIGH_RISK_TLDS
        _safe_check(checks, "tld_risk", lambda: {
            "value": tld,
            "flagged": risky_tld,
            "detail": f"{'High-risk' if risky_tld else 'Normal'} TLD: {tld or '(none)'}"
        })
        if risky_tld:
            score += 12

        no_https = parsed.scheme == "http"
        _safe_check(checks, "has_https", lambda: {
            "value": not no_https,
            "flagged": no_https,
            "detail": "No HTTPS — unencrypted" if no_https else "HTTPS present"
        })
        if no_https:
            score += 10

        url_lower = raw_url.lower()
        found_kw = [k for k in SUSPICIOUS_KEYWORDS if k in url_lower]
        kw_score = min(len(found_kw) * 4, 20)
        if trusted_domain:
            # Trusted domains frequently contain benign login/account paths.
            kw_score = int(round(kw_score * 0.3))
        _safe_check(checks, "suspicious_keywords", lambda: {
            "value": found_kw,
            "flagged": len(found_kw) >= 2,
            "detail": f"Keywords: {', '.join(found_kw)}" if found_kw else "No suspicious keywords"
        })
        score += kw_score

        subdomain_count = len(ext.subdomain.split(".")) if ext.subdomain else 0
        flag7 = subdomain_count > 2
        _safe_check(checks, "subdomain_count", lambda: {
            "value": subdomain_count,
            "flagged": flag7,
            "detail": f"{subdomain_count} subdomain(s) {'(suspicious >2)' if flag7 else '(normal)'}"
        })
        if flag7:
            score += 10

        special = len(re.findall(r"[@\-_~%!$&'()*+,;=]", raw_url))
        ratio = special / max(len(raw_url), 1)
        flag8 = ratio > 0.05
        _safe_check(checks, "special_char_ratio", lambda: {
            "value": round(ratio, 4),
            "flagged": flag8,
            "detail": f"Special char ratio: {ratio * 100:.1f}% {'(suspicious)' if flag8 else '(normal)'}"
        })
        if flag8:
            score += 8

        ent = shannon_entropy(raw_url)
        flag9 = ent > 3.8
        _safe_check(checks, "url_entropy", lambda: {
            "value": round(ent, 2),
            "flagged": flag9,
            "detail": f"Entropy: {ent:.2f} {'(high — obfuscation)' if flag9 else '(normal)'}"
        })
        if flag9:
            score += 7

        port_match = re.search(r":(\d{2,5})/", raw_url)
        port = port_match.group(1) if port_match else None
        flag10 = bool(port_match) and port not in ("80", "443", "8080", "8443")
        _safe_check(checks, "has_port", lambda: {
            "value": port,
            "flagged": flag10,
            "detail": f"Port {port} detected" if flag10 else "No suspicious port"
        })
        if flag10:
            score += 8

        hex_matches = re.findall(r"%[0-9a-fA-F]{2}", raw_url)
        flag11 = len(hex_matches) >= 3
        _safe_check(checks, "hex_encoding", lambda: {
            "value": len(hex_matches),
            "flagged": flag11,
            "detail": f"{len(hex_matches)} hex-encoded chars {'(obfuscation)' if flag11 else ''}".strip()
        })
        if flag11:
            score += 10

        domain_len = len(full_domain)
        flag12 = domain_len > 30
        _safe_check(checks, "domain_length", lambda: {
            "value": domain_len,
            "flagged": flag12,
            "detail": f"Domain: {domain_len} chars {'(suspiciously long)' if flag12 else '(normal)'}"
        })
        if flag12:
            score += 6

        is_short = any(s == hostname or hostname.endswith("." + s) for s in URL_SHORTENERS)
        _safe_check(checks, "is_shortener", lambda: {
            "value": is_short,
            "flagged": is_short,
            "detail": "URL shortener detected — destination unknown" if is_short else "Not a shortener"
        })
        if is_short:
            score += 5

        has_at = "@" in raw_url
        _safe_check(checks, "has_at_symbol", lambda: {
            "value": has_at,
            "flagged": has_at,
            "detail": "@ symbol in URL (browser ignores everything before @)" if has_at else "No @ symbol"
        })
        if has_at:
            score += 10

        has_double = "//" in path
        _safe_check(checks, "has_double_slash", lambda: {
            "value": has_double,
            "flagged": has_double,
            "detail": "Double slash in path (suspicious)" if has_double else "Normal path"
        })
        if has_double:
            score += 5

        domain_age_days = None
        whois_registrar = "unknown"
        whois_privacy = False
        try:
            w = whois.whois(full_domain)
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            if creation:
                domain_age_days = (datetime.now() - creation).days
                whois_registrar = str(w.registrar or "unknown")[:60]
                whois_privacy = any(
                    word in whois_registrar.lower() for word in ["privacy", "proxy", "whoisguard", "protect"]
                )
                if domain_age_days < 30:
                    score += 15
                elif domain_age_days < 90:
                    score += 8
        except Exception as exc:
            logger.debug(f"WHOIS failed for {full_domain}: {exc}")

        _safe_check(checks, "domain_age", lambda: {
            "value": domain_age_days,
            "flagged": domain_age_days is not None and domain_age_days < 30,
            "detail": f"{domain_age_days} days old" if domain_age_days is not None else "Age unknown"
        })
        _safe_check(checks, "whois_privacy", lambda: {
            "value": whois_privacy,
            "flagged": whois_privacy,
            "detail": f"Registrar: {whois_registrar}"
        })

        ssl_valid = False
        ssl_self_signed = False
        ssl_issuer = "unknown"
        try:
            context = ssl.create_default_context()
            conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname)
            conn.settimeout(3.0)
            conn.connect((hostname, 443))
            cert = conn.getpeercert()
            ssl_valid = True
            issuer = dict(x[0] for x in cert.get("issuer", []))
            ssl_issuer = issuer.get("organizationName", "unknown")
            conn.close()
        except ssl.SSLCertVerificationError:
            ssl_self_signed = True
            score += 10
        except Exception:
            ssl_valid = False

        _safe_check(checks, "ssl_valid", lambda: {
            "value": ssl_valid,
            "flagged": not ssl_valid,
            "detail": f"SSL: {'valid' if ssl_valid else 'invalid/self-signed'}, Issuer: {ssl_issuer}"
        })

        # Additional low-cost heuristic checks to keep feature set broad and deterministic.
        extra_flags = {
            "long_path": len(path) > 80,
            "many_dots": raw_url.count(".") > 5,
            "many_slashes": raw_url.count("/") > 10,
            "query_heavy": raw_url.count("=") > 6,
            "digit_heavy": (sum(ch.isdigit() for ch in raw_url) / max(len(raw_url), 1)) > 0.3,
            "punycode": "xn--" in hostname,
            "dash_heavy": hostname.count("-") >= 4,
            "underscore_domain": "_" in hostname,
            "ends_with_exe": path.lower().endswith(".exe"),
            "multiple_params": parsed.query.count("&") >= 5,
            "php_login": "login.php" in path.lower(),
            "secure_word_no_https": "secure" in url_lower and parsed.scheme != "https",
            "verify_word": "verify" in url_lower,
            "account_word": "account" in url_lower,
            "suspended_word": "suspend" in url_lower,
            "free_word": "free" in url_lower,
            "urgent_word": "urgent" in url_lower,
            "bank_word": "bank" in url_lower,
            "credential_word": "credential" in url_lower,
            "redirect_hint": "redirect" in url_lower,
            "token_hint": "token" in url_lower,
            "session_hint": "session" in url_lower,
            "auth_hint": "auth" in url_lower,
            "localhost_hint": hostname in ("localhost", "127.0.0.1"),
        }
        for name, flagged in extra_flags.items():
            if trusted_domain and name in {
                "verify_word",
                "account_word",
                "bank_word",
                "credential_word",
                "redirect_hint",
                "token_hint",
                "session_hint",
                "auth_hint",
            }:
                flagged = False
            checks[name] = {
                "value": flagged,
                "flagged": flagged,
                "detail": "Triggered" if flagged else "Not triggered",
            }
            if flagged and name not in ("localhost_hint",):
                score += 1

        if trusted_domain and not has_ip:
            # Precision guard: reduce heuristic inflation for trusted domains.
            score = max(0, score - 12)

        if score >= 40:
            risk_level = "high"
        elif score >= 20:
            risk_level = "medium"
        else:
            risk_level = "low"

        result.update(
            {
                "raw_score": score,
                "risk_level": risk_level,
                "url_length": length,
                "has_ip_address": has_ip,
                "typosquat_match": checks.get("typosquat_match"),
                "domain_age_days": domain_age_days,
                "ssl_valid": ssl_valid,
                "ssl_self_signed": ssl_self_signed,
                "ssl_issuer": ssl_issuer,
                "redirect_count": 0,
                "subdomain_count": subdomain_count,
                "special_char_ratio": round(ratio, 4),
                "url_entropy": round(ent, 2),
                "https_present": not no_https,
                "tld": tld,
                "tld_risk_score": 0.85 if risky_tld else 0.1,
                "whois_registrar": whois_registrar,
                "whois_privacy_masked": whois_privacy,
                "suspicious_keywords": found_kw,
                "is_shortener": is_short,
                "trusted_domain": trusted_domain,
                "checks": checks,
                "hyperlink_analysis": {
                    "full_url": raw_url,
                    "hostname": hostname,
                    "path": path,
                    "protocol": parsed.scheme + ":",
                    "query_params_count": len(parsed.query.split("&")) if parsed.query else 0,
                    "tld": tld,
                    "port": parsed.port,
                },
            }
        )

    except Exception as exc:
        logger.error(f"URL analysis failed for {raw_url}: {exc}")
        result.update({
            "raw_score": 10,
            "risk_level": "unknown",
            "error": str(exc),
            "checks": {},
            "hyperlink_analysis": {},
        })

    return result
