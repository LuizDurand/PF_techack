"""DNS Dynamic Checker - Detects dynamic DNS providers"""
import re
from urllib.parse import urlparse
import tldextract

# List of known dynamic DNS providers
DYNAMIC_DNS_PROVIDERS = {
    'no-ip.com',
    'no-ip.org',
    'noip.com',
    'duckdns.org',
    'dynu.com',
    'dynv6.net',
    'freedns.afraid.org',
    'cloudapp.net',
    'azurewebsites.net',
    'herokuapp.com',
    'cloudfront.net',
    'github.io',
    'ddns.net',
    'hopto.org',
    'zapto.org',
    'sytes.net'
}

def is_dynamic_dns(url: str) -> dict:
    """
    Check if a URL uses a dynamic DNS provider
    Returns dict with result and provider if found
    """
    try:
        # Extract domain parts
        ext = tldextract.extract(url)
        domain = f"{ext.domain}.{ext.suffix}"
        
        # Check against known providers
        is_dynamic = domain in DYNAMIC_DNS_PROVIDERS
        
        # Check common patterns
        dynamic_patterns = [
            r'dyn[0-9]*\.', 
            r'dynamic[0-9]*\.',
            r'ddns[0-9]*\.',
        ]
        
        for pattern in dynamic_patterns:
            if re.search(pattern, url, re.IGNORECASE):
                is_dynamic = True
                break
                
        return {
            "is_dynamic_dns": is_dynamic,
            "provider": domain if is_dynamic else None,
            "risk_score": 0.8 if is_dynamic else 0.0  # High risk score for dynamic DNS
        }
        
    except Exception as e:
        return {
            "is_dynamic_dns": False,
            "provider": None,
            "risk_score": 0.0,
            "error": str(e)
        }