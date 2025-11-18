import requests

UA = {"User-Agent": "PhishGuard/1.0"}

def check_redirects(url: str):
    try:
        r = requests.get(url, headers=UA, timeout=5, allow_redirects=True)
        chain = [h.headers.get('Location') for h in r.history if 'Location' in h.headers or getattr(h, 'is_redirect', False)]
        return {"n_redirects": len(r.history), "chain": [c for c in chain if c]}
    except Exception:
        return {"n_redirects": None, "chain": []}
