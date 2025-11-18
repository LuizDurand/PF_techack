import requests
from bs4 import BeautifulSoup

UA = {"User-Agent": "PhishGuard/1.0"}

def analyze_html(url: str):
    try:
        r = requests.get(url, headers=UA, timeout=5, allow_redirects=True)
        r.raise_for_status()  # Raise exception for 4xx and 5xx status codes
        
        soup = BeautifulSoup(r.text, "html.parser")
        forms = soup.find_all("form")
        
        # Analyze login forms
        has_login = any(
            "password" in (inp.get("type", "").lower()) or
            "senha" in (inp.get("placeholder", "").lower()) or
            "login" in (f.get("action", "").lower())
            for f in forms for inp in f.find_all("input")
        )
        
        # Analyze text for sensitive information requests
        txt = soup.get_text(" ").lower()
        sensitive_keywords = [
            "cpf", "cartão", "card", "senha", "password",
            "rg", "identidade", "credit", "débito", "debit",
            "conta", "account", "banco", "bank"
        ]
        asks_sensitive = any(k in txt for k in sensitive_keywords)
        
        # Check for suspicious scripts
        scripts = soup.find_all("script")
        suspicious_js = any(
            "password" in s.text.lower() or
            "login" in s.text.lower() or
            "form" in s.text.lower()
            for s in scripts if s.text
        )
        
        return {
            "forms": len(forms),
            "has_login": has_login,
            "asks_sensitive": asks_sensitive,
            "status_code": r.status_code,
            "suspicious_js": suspicious_js,
            "content_length": len(r.content),
            "content_type": r.headers.get("content-type", ""),
            "server": r.headers.get("server", "")
        }
    except requests.RequestException as e:
        return {
            "forms": None,
            "has_login": None,
            "asks_sensitive": None,
            "status_code": getattr(e.response, "status_code", None),
            "error": str(e),
            "suspicious_js": None,
            "content_length": None,
            "content_type": None,
            "server": None
        }
