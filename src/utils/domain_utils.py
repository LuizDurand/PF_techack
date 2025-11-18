import tldextract

def get_etld1(host: str) -> str:
    """
    Retorna o domínio registrável (eTLD+1).
    Ex.: www.secure.itau.com.br -> itau.com.br
    """
    if not host:
        return ""
    ext = tldextract.extract(host)
    if not ext.registered_domain:
        # Fallback: junta domain + suffix
        parts = [p for p in [ext.domain, ext.suffix] if p]
        return ".".join(parts)
    return ext.registered_domain

def normalize_host(host: str) -> str:
    return (host or "").strip().lower()
