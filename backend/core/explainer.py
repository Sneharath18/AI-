def build_explanation(features, threat, verdict, original_input, input_type) -> str:
    parts = []
    checks = features.get("checks", {})

    if input_type == "sms":
        analysis = features.get("sms_analysis", {})
        kw = analysis.get("suspicious_keywords_found", [])
        if kw:
            parts.append(f"contains suspicious keywords: <strong>{', '.join(kw[:3])}</strong>")
        if analysis.get("url_present"):
            parts.append("contains a URL link (major smishing indicator)")
        if analysis.get("urgency_words"):
            parts.append(f"uses urgency language: <strong>{', '.join(analysis['urgency_words'][:2])}</strong>")
        phone = features.get("phone_analysis", {})
        if phone and not phone.get("valid", True):
            parts.append("sender number is invalid or unverifiable")

    elif input_type == "email":
        analysis = features.get("email_analysis", {})
        if analysis.get("phishing_keywords_found"):
            parts.append(f"contains known phishing phrases: <strong>\"{analysis['phishing_keywords_found'][0]}\"</strong>")
        if analysis.get("generic_greeting"):
            parts.append("uses a generic greeting (\"Dear Customer\")")
        if analysis.get("urgency_phrases"):
            parts.append(f"creates urgency: \"{analysis['urgency_phrases'][0]}\"")

    else:
        if checks.get("has_ip_address", {}).get("flagged"):
            parts.append("uses an IP address instead of a domain name")
        typo = checks.get("typosquat_match", {})
        if typo.get("flagged"):
            parts.append(f"is a typosquat of <strong>{typo.get('value')}</strong> (edit distance: {typo.get('distance')})")
        age = features.get("domain_age_days")
        if age is not None and age < 30:
            parts.append(f"domain is only <strong>{age} days old</strong>")
        if features.get("ssl_self_signed"):
            parts.append("uses a self-signed SSL certificate")
        if checks.get("tld_risk", {}).get("flagged"):
            parts.append(f"uses high-risk TLD <strong>{features.get('tld')}</strong>")
        vt = threat.get("virustotal", {})
        if vt.get("malicious", 0) > 0:
            parts.append(f"flagged by <strong>{vt['malicious']} of {vt.get('total', 0)} VirusTotal engines</strong>")
        if threat.get("phishtank", {}).get("in_database"):
            parts.append("is in the <strong>PhishTank confirmed phishing database</strong>")
        if threat.get("google_safe_browsing", {}).get("threat_found"):
            parts.append("is blocked by <strong>Google Safe Browsing</strong>")

    if not parts:
        if verdict == "safe":
            return f"This {input_type} passed all safety checks — no phishing indicators detected. Domain reputation is clean across available threat feeds."
        return f"Multiple heuristic checks flagged this {input_type} as {verdict}. Proceed with caution."

    count = len(parts)
    reasons = "; ".join(parts[:3])
    models_agree = "All" if verdict == "phishing" else "Some"
    return (
        f"This {input_type} <strong>{reasons}</strong>. "
        f"<strong>{count} indicator(s) flagged</strong>. "
        f"{models_agree} detection modules agree: <strong>{verdict.upper()}</strong>."
    )
