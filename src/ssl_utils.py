import ssl, socket, re
from datetime import datetime

# Fetch issuer and validity of certificate (HTTPS only)
def fetch_ssl_info(url: str):
    host = re.sub(r"^https?://", "", url).split("/")[0]
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        issuer = dict(x[0] for x in cert.get('issuer', ())).get('organizationName')
        # notBefore / notAfter format example: 'Nov  1 00:00:00 2024 GMT'
        not_before = datetime.strptime(cert['notBefore'], "%b %d %H:%M:%S %Y %Z")
        not_after = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - datetime.utcnow()).days
        return {"issuer": issuer, "days_left": days_left}
    except Exception:
        return {"issuer": None, "days_left": None}
