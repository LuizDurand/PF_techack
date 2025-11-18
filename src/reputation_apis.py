import requests
import os
from typing import Dict, Any
from dotenv import load_dotenv

# Carrega variáveis de ambiente
load_dotenv()

# Chaves de API (idealmente armazenadas em variáveis de ambiente)
PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY")
GOOGLE_SAFE_BROWSING_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

async def check_phishtank(url: str) -> Dict[str, Any]:
    """Verifica URL no PhishTank"""
    if not PHISHTANK_API_KEY:
        return {"status": "api_key_missing"}
    
    try:
        headers = {
            "User-Agent": "PhishGuard/1.0",
            "api_key": PHISHTANK_API_KEY
        }
        params = {"url": url, "format": "json"}
        response = requests.post(
            "http://checkurl.phishtank.com/checkurl/",
            headers=headers,
            data=params,
            timeout=5
        )
        
        if response.status_code == 200:
            data = response.json()
            return {
                "status": "success",
                "in_database": data.get("results", {}).get("in_database", False),
                "verified": data.get("results", {}).get("verified", False),
                "details": data.get("results", {})
            }
        return {"status": "error", "error": f"Status code: {response.status_code}"}
        
    except Exception as e:
        return {"status": "error", "error": str(e)}

async def check_safe_browsing(url: str) -> Dict[str, Any]:
    """Verifica URL no Google Safe Browsing"""
    if not GOOGLE_SAFE_BROWSING_KEY:
        return {"status": "api_key_missing"}
    
    try:
        api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_KEY}"
        payload = {
            "client": {
                "clientId": "PhishGuard",
                "clientVersion": "1.0"
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION"
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        
        response = requests.post(api_url, json=payload, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            return {
                "status": "success",
                "threats_found": bool(data.get("matches", [])),
                "details": data.get("matches", [])
            }
        return {"status": "error", "error": f"Status code: {response.status_code}"}
        
    except Exception as e:
        return {"status": "error", "error": str(e)}

async def check_virustotal(url: str) -> Dict[str, Any]:
    """Verifica URL no VirusTotal"""
    if not VIRUSTOTAL_API_KEY:
        return {"status": "api_key_missing"}
    
    try:
        headers = {
            "x-apikey": VIRUSTOTAL_API_KEY
        }
        # Primeiro, envia a URL para análise
        response = requests.post(
            "https://www.virustotal.com/vtapi/v2/url/scan",
            data={"url": url},
            headers=headers,
            timeout=5
        )
        
        if response.status_code == 200:
            scan_data = response.json()
            # Aguarda alguns segundos e obtém o resultado
            response = requests.get(
                "https://www.virustotal.com/vtapi/v2/url/report",
                params={"apikey": VIRUSTOTAL_API_KEY, "resource": url},
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    "status": "success",
                    "positives": data.get("positives", 0),
                    "total": data.get("total", 0),
                    "scan_date": data.get("scan_date"),
                    "details": data.get("scans", {})
                }
        
        return {"status": "error", "error": f"Status code: {response.status_code}"}
        
    except Exception as e:
        return {"status": "error", "error": str(e)}

async def check_all_reputation(url: str) -> Dict[str, Any]:
    """Verifica URL em todas as APIs de reputação disponíveis"""
    phishtank = await check_phishtank(url)
    safe_browsing = await check_safe_browsing(url)
    virustotal = await check_virustotal(url)
    
    is_malicious = (
        phishtank.get("in_database", False) or
        safe_browsing.get("threats_found", False) or
        (virustotal.get("positives", 0) > 0)
    )
    
    return {
        "is_malicious": is_malicious,
        "sources": {
            "phishtank": phishtank,
            "safe_browsing": safe_browsing,
            "virustotal": virustotal
        }
    }