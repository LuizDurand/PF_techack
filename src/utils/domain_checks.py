import difflib
from src.utils.domain_utils import get_etld1, normalize_host

DYNAMIC_DNS_PROVIDERS = [
    "duckdns.org", "no-ip.org", "hopto.org", "dynu.net", "ddns.net",
    "zapto.org", "servebeer.com", "freeddns.org", "myftp.biz", "sytes.net"
]

# Use marcas em eTLD+1
BRANDS_ETLD1 = [
    "google.com", "microsoft.com", "paypal.com", "nubank.com.br",
    "itau.com.br", "bradesco.com.br", "bancointer.com.br",
    "facebook.com", "instagram.com", "gov.br"
]

def is_dynamic_dns(host: str) -> tuple[bool, str | None]:
    h = normalize_host(host)
    for prov in DYNAMIC_DNS_PROVIDERS:
        if h.endswith(prov):
            return True, prov
    return False, None

def brand_similarity_etld1(host: str, threshold: float = 0.85):
    """
    Compara o eTLD+1 do host com marcas conhecidas.
    Retorna: (matched_brand, highest_similarity, is_typosquatting)
    """
    etld1 = get_etld1(host)
    if not etld1:
        return None, 0.0, False

    best_brand, best_score = None, 0.0
    for brand in BRANDS_ETLD1:
        ratio = difflib.SequenceMatcher(None, etld1, brand).ratio()
        if ratio > best_score:
            best_brand, best_score = brand, ratio

    is_typos = best_score >= threshold and normalize_host(etld1) != normalize_host(best_brand or "")
    return best_brand, best_score, is_typos
