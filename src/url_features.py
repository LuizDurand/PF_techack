import re
from urllib.parse import urlparse
from .utils.dns_checker import is_dynamic_dns
from .utils.brand_checker import check_brand_similarity

SUS_CHARS = re.compile(r"[@%]|--|__|\\\\")

def extract_features(url: str):
    p = urlparse(url if re.match(r"^https?://", url) else f"http://{url}")
    host = p.hostname or ""
    path = p.path or "/"

    parts = host.split(".")
    subdomains = parts[:-2] if len(parts) >= 3 else []
    numbers_in_domain = sum(c.isdigit() for c in host)
    sus_chars = len(SUS_CHARS.findall(url))

    # Check for dynamic DNS
    dns_info = is_dynamic_dns(url)
    brand_info = check_brand_similarity(url)
    
    return {
        "url_len": len(url),
        "host_len": len(host),
        "n_subdomains": len(subdomains),
        "has_ip_as_host": bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host)),
        "dynamic_dns": dns_info,
        "brand_similarity": brand_info,
        "numbers_in_domain": numbers_in_domain,
        "sus_chars": sus_chars,
        "path_depth": path.count("/"),
        "tld": parts[-1] if parts else "",
    }
