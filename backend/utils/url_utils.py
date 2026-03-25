import httpx
import ssl
import hashlib
from urllib.parse import urlparse, parse_qs, urljoin
from typing import Optional, Dict, Any
import asyncio
from loguru import logger


async def expand_url(url: str, max_redirects: int = 10) -> tuple[str, int]:
    """
    Follow HTTP redirects and return final URL with redirect count.
    Returns (final_url, redirect_count)
    """
    if not url.startswith('http'):
        url = 'https://' + url

    redirect_count = 0
    current_url = url
    visited = set()

    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=5.0,
            verify=False,
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=1)
        ) as client:
            for _ in range(max_redirects):
                if current_url in visited:
                    break
                visited.add(current_url)

                try:
                    response = await client.get(current_url, allow_redirects=False)

                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get('location')
                        if location:
                            current_url = urljoin(current_url, location)
                            redirect_count += 1
                        else:
                            break
                    else:
                        break
                except Exception as e:
                    logger.debug(f"Redirect follow error: {e}")
                    break
    except Exception as e:
        logger.debug(f"URL expansion error: {e}")

    return current_url, redirect_count


def parse_url(url: str) -> Dict[str, Any]:
    """Extract URL components"""
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        parsed = urlparse(url)
        return {
            'scheme': parsed.scheme,
            'netloc': parsed.netloc,
            'hostname': parsed.hostname,
            'port': parsed.port,
            'path': parsed.path,
            'query': parsed.query,
            'fragment': parsed.fragment,
            'params': parse_qs(parsed.query)
        }
    except Exception as e:
        logger.error(f"URL parse error: {e}")
        return {}


def extract_domain(url: str) -> Optional[str]:
    """Extract domain from URL"""
    try:
        parsed = parse_url(url)
        return parsed.get('hostname', '').lower() if parsed else None
    except:
        return None


def count_subdomains(hostname: str) -> int:
    """Count subdomains in hostname"""
    if not hostname:
        return 0
    parts = hostname.split('.')
    # Subtract 1 for TLD and 1 for domain name
    return max(0, len(parts) - 2)


def has_ip_in_url(hostname: str) -> bool:
    """Check if hostname is an IP address"""
    if not hostname:
        return False
    parts = hostname.split('.')
    if len(parts) == 4:
        return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)
    return False


def calculate_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string"""
    import math
    from collections import Counter
    if not s:
        return 0.0
    counts = Counter(s)
    entropy = -sum((count / len(s)) * math.log2(count / len(s))
                   for count in counts.values())
    return entropy


async def get_ssl_certificate_info(hostname: str) -> Dict[str, Any]:
    """Get SSL certificate information"""
    result = {
        'valid': False,
        'self_signed': False,
        'issuer': None,
        'days_remaining': None,
        'wildcard': False
    }

    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        with ssl.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    # Check if self-signed
                    issuer = cert.get('issuer', [])
                    result['issuer'] = str(issuer)
                    result['self_signed'] = cert.get(
                        'issuer') == cert.get('subject')

                    # Check validity
                    result['valid'] = True

                    # Check wildcard
                    san = cert.get('subjectAltName', [])
                    result['wildcard'] = any(
                        '*' in name for typ, name in san if typ == 'DNS')

                    # Days remaining
                    from datetime import datetime
                    not_after_str = cert.get('notAfter')
                    if not_after_str:
                        not_after = datetime.strptime(
                            not_after_str, '%b %d %H:%M:%S %Y %Z')
                        days = (not_after - datetime.utcnow()).days
                        result['days_remaining'] = max(0, days)
    except ssl.SSLError as e:
        logger.debug(f"SSL error for {hostname}: {e}")
        result['valid'] = False
    except Exception as e:
        logger.debug(f"SSL certificate fetch error: {e}")

    return result


def hash_ip(ip: str) -> str:
    """Hash IP address for privacy"""
    return hashlib.sha256(ip.encode()).hexdigest()[:16]
