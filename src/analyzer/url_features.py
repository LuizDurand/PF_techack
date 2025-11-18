from urllib.parse import urlparse
from src.utils.domain_checks import is_dynamic_dns, brand_similarity_etld1
from src.utils.domain_utils import normalize_host

def compute_url_features(url: str) -> dict:
    """
    Extrai features principais relativas a host/url, incluindo:
    - dynamic DNS (boolean + provider)
    - brand similarity (marcas, highest score, matched brand, flags)
    - medidas simples (comprimento, subdomínios, etc.)
    """
    parsed = urlparse(url)
    host = normalize_host(parsed.hostname or "")

    # --- Dynamic DNS ---
    is_dyn, provider = is_dynamic_dns(host)
    dynamic_dns = {
        "is_dynamic_dns": is_dyn,
        "provider": provider,
        "risk_score": 0.35 if is_dyn else 0.0,
    }

    # --- Similaridade com marcas (sobre eTLD+1) ---
    matched_brand, highest, is_typo = brand_similarity_etld1(host)
    brand_similarity = {
        "similar_brands": ([matched_brand] if matched_brand else []),
        "highest_similarity": round(float(highest or 0.0), 3),
        "matched_brand": matched_brand,
        "risk_score": 0.4 if is_typo else 0.0,
        "is_typosquatting": bool(is_typo),
    }

    # --- Outras features simples ---
    path_depth = len([p for p in (parsed.path or "/").split("/") if p])
    n_subdomains = len(host.split(".")) - 2 if host else 0

    return {
        "url_len": len(url or ""),
        "host_len": len(host or ""),
        "n_subdomains": max(0, n_subdomains),
        "has_ip_as_host": False,  # opcional: implemente um detector de IPv4/IPv6
        "dynamic_dns": dynamic_dns,
        "brand_similarity": brand_similarity,
        "numbers_in_domain": sum(c.isdigit() for c in host),
        "sus_chars": sum(c in "@$!%*?=+^~" for c in (parsed.netloc or "")),
        "path_depth": path_depth,
        "tld": (host.split(".")[-1] if "." in host else ""),
    }
