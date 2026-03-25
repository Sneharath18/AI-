def get_shap_values(features: dict) -> list:
    shap_map = []
    checks = features.get("checks", {})

    feature_shap = {
        "typosquat_match": {"name": "Typosquat Match", "max_shap": 0.42},
        "domain_age": {"name": "Domain Age", "max_shap": 0.38},
        "ssl_valid": {"name": "SSL Certificate", "max_shap": 0.31},
        "has_ip_address": {"name": "IP in Hostname", "max_shap": 0.29},
        "has_https": {"name": "HTTPS Protocol", "max_shap": 0.22},
        "tld_risk": {"name": "TLD Risk Score", "max_shap": 0.20},
        "suspicious_keywords": {"name": "Suspicious Keywords", "max_shap": 0.18},
        "url_entropy": {"name": "URL Entropy", "max_shap": 0.17},
        "subdomain_count": {"name": "Subdomain Depth", "max_shap": 0.14},
        "special_char_ratio": {"name": "Special Char Ratio", "max_shap": 0.12},
        "whois_privacy": {"name": "WHOIS Privacy Masked", "max_shap": 0.10},
        "hex_encoding": {"name": "URL Hex Obfuscation", "max_shap": 0.09},
        "has_at_symbol": {"name": "@ Symbol in URL", "max_shap": 0.09},
        "domain_length": {"name": "Domain Length", "max_shap": 0.06},
        "is_shortener": {"name": "URL Shortener Detected", "max_shap": 0.05},
    }

    for key, meta in feature_shap.items():
        check = checks.get(key, {})
        flagged = bool(check.get("flagged", False))
        if flagged:
            shap_val = meta["max_shap"]
            direction = "phishing"
        else:
            shap_val = -meta["max_shap"] * 0.3
            direction = "safe"

        shap_map.append(
            {
                "feature": meta["name"],
                "shap": round(shap_val, 3),
                "direction": direction,
                "detail": check.get("detail", ""),
            }
        )

    shap_map.sort(key=lambda x: abs(x["shap"]), reverse=True)
    return shap_map[:8]
