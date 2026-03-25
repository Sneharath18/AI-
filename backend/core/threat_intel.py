import base64
import os
from urllib.parse import urlparse

import httpx
from loguru import logger

TIMEOUT = 5.0


async def _vt_lookup(client: httpx.AsyncClient, url: str) -> dict:
    out = {"status": "unavailable", "malicious": 0, "suspicious": 0, "harmless": 0, "total": 0}
    try:
        vt_key = os.getenv("VIRUSTOTAL_API_KEY", "")
        if not vt_key:
            return {"status": "no_api_key", "malicious": 0, "suspicious": 0, "harmless": 0, "total": 0}

        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        headers = {"x-apikey": vt_key}
        resp = await client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers, timeout=TIMEOUT)
        if resp.status_code != 200:
            return {"status": "not_found", "malicious": 0, "suspicious": 0, "harmless": 0, "total": 0}

        data = resp.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        total = int(sum(v for v in stats.values() if isinstance(v, int)) or 0)
        return {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "total": total,
            "status": "malicious" if malicious > 0 else "clean",
        }
    except Exception as exc:
        logger.warning(f"VirusTotal failed: {exc}")
        return out


async def _phishtank_lookup(client: httpx.AsyncClient, url: str) -> dict:
    out = {"status": "unavailable", "in_database": False, "verified": False, "phish_id": None}
    try:
        pt_key = os.getenv("PHISHTANK_API_KEY", "")
        data = {"url": url, "format": "json"}
        if pt_key:
            data["app_key"] = pt_key
        headers = {"User-Agent": "PhishGuard-AI/1.0"}
        resp = await client.post("https://checkurl.phishtank.com/checkurl/", data=data, headers=headers, timeout=TIMEOUT)
        if resp.status_code != 200:
            return {"status": "not_found", "in_database": False, "verified": False, "phish_id": None}

        body = resp.json().get("results", {})
        in_db = bool(body.get("in_database", False))
        verified = bool(body.get("verified", False))
        return {
            "in_database": in_db,
            "verified": verified,
            "phish_id": body.get("phish_id"),
            "status": "phishing" if in_db else "clean",
        }
    except Exception as exc:
        logger.warning(f"PhishTank failed: {exc}")
        return out


async def _gsb_lookup(client: httpx.AsyncClient, url: str) -> dict:
    out = {"status": "unavailable", "threat_found": False, "threat_type": None}
    try:
        key = os.getenv("GOOGLE_SAFE_BROWSING_KEY", "")
        if not key:
            return {"status": "no_api_key", "threat_found": False, "threat_type": None}

        payload = {
            "client": {"clientId": "phishguard-ai", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        resp = await client.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
            json=payload,
            timeout=TIMEOUT,
        )
        if resp.status_code != 200:
            return {"status": "not_found", "threat_found": False, "threat_type": None}

        matches = resp.json().get("matches", [])
        return {
            "threat_found": len(matches) > 0,
            "threat_type": matches[0].get("threatType") if matches else None,
            "status": "malicious" if matches else "clean",
        }
    except Exception as exc:
        logger.warning(f"Google Safe Browsing failed: {exc}")
        return out


async def _urlhaus_lookup(client: httpx.AsyncClient, url: str) -> dict:
    out = {"status": "unavailable", "query_status": "unknown", "threat": None}
    try:
        api = os.getenv("URLHAUS_API", "https://urlhaus-api.abuse.ch/v1/url/")
        resp = await client.post(
            api,
            data={"url": url},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=TIMEOUT,
        )
        if resp.status_code != 200:
            return {"status": "not_found", "query_status": "unknown", "threat": None}

        body = resp.json()
        q = body.get("query_status", "")
        return {
            "query_status": q,
            "threat": body.get("threat"),
            "status": "malicious" if q in ("ok", "is_host") else "clean",
        }
    except Exception as exc:
        logger.warning(f"URLhaus failed: {exc}")
        return out


async def _redirect_lookup(client: httpx.AsyncClient, url: str) -> dict:
    try:
        resp = await client.head(url, follow_redirects=True, timeout=4.0)
        return {"redirect_count": len(resp.history), "final_url": str(resp.url), "status_code": resp.status_code}
    except Exception as exc:
        logger.debug(f"Redirect check failed: {exc}")
        return {"redirect_count": 0, "final_url": url, "status_code": None}


async def run_threat_intel(url: str) -> dict:
    if not isinstance(url, str):
        url = str(url or "")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    if not parsed.netloc:
        return {
            "virustotal": {"status": "skipped", "malicious": 0, "suspicious": 0, "harmless": 0, "total": 0},
            "phishtank": {"status": "skipped", "in_database": False, "verified": False, "phish_id": None},
            "google_safe_browsing": {"status": "skipped", "threat_found": False, "threat_type": None},
            "urlhaus": {"status": "skipped", "query_status": "unknown", "threat": None},
            "redirect_info": {"redirect_count": 0, "final_url": url, "status_code": None},
        }

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as client:
            vt = await _vt_lookup(client, url)
            pt = await _phishtank_lookup(client, url)
            gsb = await _gsb_lookup(client, url)
            uh = await _urlhaus_lookup(client, url)
            redirect = await _redirect_lookup(client, url)

        return {
            "virustotal": vt,
            "phishtank": pt,
            "google_safe_browsing": gsb,
            "urlhaus": uh,
            "redirect_info": redirect,
        }
    except Exception as exc:
        logger.warning(f"run_threat_intel fallback: {exc}")
        return {
            "virustotal": {"status": "unavailable", "malicious": 0, "suspicious": 0, "harmless": 0, "total": 0},
            "phishtank": {"status": "unavailable", "in_database": False, "verified": False, "phish_id": None},
            "google_safe_browsing": {"status": "unavailable", "threat_found": False, "threat_type": None},
            "urlhaus": {"status": "unavailable", "query_status": "unknown", "threat": None},
            "redirect_info": {"redirect_count": 0, "final_url": url, "status_code": None},
        }


class ThreatIntelCompat:
    def __init__(self):
        self.timeout = TIMEOUT

    async def _virustotal_lookup(self, url: str):
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as client:
            return await _vt_lookup(client, url)

    async def _phishtank_lookup(self, url: str):
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as client:
            return await _phishtank_lookup(client, url)

    async def _ip_reputation_lookup(self, url: str):
        try:
            host = urlparse(url).hostname or ""
            is_ip = bool(host and all(p.isdigit() and 0 <= int(p) <= 255 for p in host.split(".") if p)) and host.count(".") == 3
            return {"blacklisted": is_ip, "country": "Unknown" if is_ip else None}
        except Exception:
            return {"blacklisted": False, "country": None}

    def _make_key(self, namespace: str, url: str):
        return f"{namespace}:{url}"

    async def lookup_url(self, url: str):
        return await run_threat_intel(url)


threat_intel = ThreatIntelCompat()


async def lookup_url_threat_intel(url: str):
    return await run_threat_intel(url)
