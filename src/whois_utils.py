import re
from datetime import datetime

try:
    import whois  # python-whois
except Exception:
    whois = None

# Returns domain age in days (or None)
def get_whois_age_days(url: str):
    host = re.sub(r"^https?://", "", url).split("/")[0]
    if whois is None:
        return None
    try:
        w = whois.whois(host)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if not created:
            return None
        return (datetime.utcnow() - created.replace(tzinfo=None)).days
    except Exception:
        return None
