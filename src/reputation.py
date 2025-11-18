import os
from urllib.parse import urlparse, quote
import requests
import json
from pathlib import Path
import logging
from datetime import datetime, timedelta
import base64
import hashlib
import asyncio
import aiohttp
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Load API keys from environment variables
PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY")
GOOGLE_SAFE_BROWSING_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

# Debug: Log which API keys are configured
logger.info(f"API Keys Status:")
logger.info(f"  PhishTank: {'✓ Configured' if PHISHTANK_API_KEY and PHISHTANK_API_KEY != 'your_phishtank_key_here' else '✗ Not configured'}")
logger.info(f"  Google Safe Browsing: {'✓ Configured' if GOOGLE_SAFE_BROWSING_KEY else '✗ Not configured'}")
logger.info(f"  VirusTotal: {'✓ Configured' if VIRUSTOTAL_API_KEY else '✗ Not configured'}")

# Cache directory for API responses
CACHE_DIR = Path(__file__).parent / "cache"
if not CACHE_DIR.exists():
    os.makedirs(CACHE_DIR)

# Local blacklist for known malicious domains
LOCAL_BLACKLIST = {
    "malicioso-exemplo.com",
    "paypal.seguro-atualizacao.com",
}

class ReputationCache:
    def __init__(self, cache_time=3600):  # Cache for 1 hour by default
        self.cache_time = cache_time
        self.cache_file = CACHE_DIR / "reputation_cache.json"
        self.cache = self._load_cache()
    
    def _load_cache(self):
        if self.cache_file.exists():
            try:
                with open(self.cache_file, 'r') as f:
                    cache = json.load(f)
                # Remove expired entries
                now = datetime.now().timestamp()
                cache = {k: v for k, v in cache.items() 
                        if v['timestamp'] + self.cache_time > now}
                return cache
            except Exception as e:
                logger.error(f"Error loading cache: {e}")
        return {}
    
    def _save_cache(self):
        try:
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f)
        except Exception as e:
            logger.error(f"Error saving cache: {e}")
    
    def get(self, key):
        entry = self.cache.get(key)
        if entry:
            if entry['timestamp'] + self.cache_time > datetime.now().timestamp():
                return entry['data']
            else:
                del self.cache[key]
                self._save_cache()
        return None
    
    def set(self, key, data):
        self.cache[key] = {
            'timestamp': datetime.now().timestamp(),
            'data': data
        }
        self._save_cache()

# Initialize cache
reputation_cache = ReputationCache()

async def check_phishtank(url, session: aiohttp.ClientSession):
    """Check URL against PhishTank database (public or with API key)"""
    cache_key = f"phishtank_{url}"
    cached = reputation_cache.get(cache_key)
    if cached:
        return cached
    
    # Try to use the public database first (works without API key)
    try:
        result = await _check_phishtank_database(url, session)
        reputation_cache.set(cache_key, result)
        return result
    except Exception as e:
        logger.warning(f"PhishTank database check failed: {e}")
        
        # Don't fallback to API - it doesn't work reliably without proper registration
        # Just return that the URL is not in our local database
        result = {"listed": False, "error": f"PhishTank database unavailable: {str(e)[:100]}"}
        return result

async def _check_phishtank_database(url, session: aiohttp.ClientSession):
    """Check URL against PhishTank public database"""
    # Cache the database for 1 hour
    db_cache_key = "phishtank_database"
    cached_db = reputation_cache.get(db_cache_key)
    
    if not cached_db:
        # Download the database (JSON format, compressed)
        db_url = "http://data.phishtank.com/data/online-valid.json.gz"
        
        try:
            async with session.get(db_url, headers={'User-Agent': 'phishing-detector/1.0'}, timeout=aiohttp.ClientTimeout(total=30)) as response:
                if response.status != 200:
                    raise Exception(f"HTTP {response.status}")
                
                import gzip
                compressed_data = await response.read()
                decompressed_data = gzip.decompress(compressed_data)
                cached_db = json.loads(decompressed_data)
                
                # Validate it's a list
                if not isinstance(cached_db, list):
                    raise Exception("Invalid database format")
                
                # Cache for 1 hour (database updates hourly)
                reputation_cache.set(db_cache_key, cached_db)
                logger.info(f"✓ PhishTank database downloaded: {len(cached_db)} entries")
        except Exception as download_error:
            logger.error(f"Failed to download PhishTank database: {download_error}")
            # Return empty list to avoid crashes, but re-raise to be handled by caller
            raise
    
    # Check if URL is in the database
    url_lower = url.lower()
    for entry in cached_db:
        if entry.get('url', '').lower() == url_lower:
            result = {
                "listed": True,
                "verified": entry.get('verified') == 'yes',
                "phish_id": entry.get('phish_id'),
                "target": entry.get('target'),
                "details": entry
            }
            reputation_cache.set(f"phishtank_{url}", result)
            return result
    
    # Not found in database
    result = {"listed": False, "verified": False}
    reputation_cache.set(f"phishtank_{url}", result)
    return result

# PhishTank API is disabled because their registration system is broken
# and the API endpoint returns HTML instead of JSON.
# We use the public database download instead (works without API key).
#
# async def _check_phishtank_api(url, session: aiohttp.ClientSession):
#     """Check URL against PhishTank API (requires API key) - DISABLED"""
#     # This endpoint is currently broken, returns HTML instead of JSON
#     pass

async def check_google_safe_browsing(url, session: aiohttp.ClientSession):
    """Check URL against Google Safe Browsing API"""
    if not GOOGLE_SAFE_BROWSING_KEY:
        return {"listed": False, "error": "Google Safe Browsing API key not configured"}
    
    cache_key = f"gsb_{url}"
    cached = reputation_cache.get(cache_key)
    if cached:
        return cached
    
    try:
        api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_KEY}"
        payload = {
            "client": {
                "clientId": "phishing-detector",
                "clientVersion": "1.0"
            },
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        
        async with session.post(api_url, json=payload) as response:
            data = await response.json()
        
        matches = data.get("matches", [])
        result = {
            "listed": len(matches) > 0,
            "threats": [match.get("threatType") for match in matches],
            "details": data
        }
        
        reputation_cache.set(cache_key, result)
        return result
        
    except Exception as e:
        logger.error(f"Google Safe Browsing API error: {e}")
        return {"listed": False, "error": str(e)}

async def check_virustotal(url, session: aiohttp.ClientSession):
    """Check URL against VirusTotal API"""
    if not VIRUSTOTAL_API_KEY:
        return {"listed": False, "error": "VirusTotal API key not configured"}
    
    cache_key = f"vt_{url}"
    cached = reputation_cache.get(cache_key)
    if cached:
        return cached
    
    try:
        headers = {
            "x-apikey": VIRUSTOTAL_API_KEY
        }
        
        # First, get the URL ID
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        
        async with session.get(api_url, headers=headers) as response:
            if response.status == 404:
                # URL not analyzed yet, submit it
                submit_url = "https://www.virustotal.com/api/v3/urls"
                data = {"url": url}
                async with session.post(submit_url, headers=headers, data=data) as submit_response:
                    if submit_response.status == 200:
                        submit_data = await submit_response.json()
                        analysis_id = submit_data.get("data", {}).get("id")
                        analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
                        async with session.get(analysis_url, headers=headers) as analysis_response:
                            data = await analysis_response.json()
                    else:
                        data = await submit_response.json()
            else:
                data = await response.json()
        
        # Process results
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("stats", {})
        result = {
            "listed": stats.get("malicious", 0) > 0,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "clean": stats.get("harmless", 0),
            "details": attributes
        }
        
        reputation_cache.set(cache_key, result)
        return result
        
    except Exception as e:
        logger.error(f"VirusTotal API error: {e}")
        return {"listed": False, "error": str(e)}

async def check_reputation(url: str):
    """Check URL reputation against all available services"""
    # Extract hostname for local blacklist check
    host = (urlparse(url).hostname or "").lower()
    
    # Check local blacklist
    local_result = {"listed": host in LOCAL_BLACKLIST}
    
    # Initialize response
    response = {
        "listed": local_result["listed"],
        "sources": ["local"] if local_result["listed"] else [],
        "details": {
            "local": local_result,
            "phishtank": None,
            "google_safe_browsing": None,
            "virustotal": None
        }
    }
    
    try:
        # Create a single session for all API calls
        async with aiohttp.ClientSession() as session:
            # Run all checks concurrently
            phishtank_result, gsb_result, vt_result = await asyncio.gather(
                check_phishtank(url, session),
                check_google_safe_browsing(url, session),
                check_virustotal(url, session)
            )
            
            # Update response
            if phishtank_result.get("listed"):
                response["listed"] = True
                response["sources"].append("phishtank")
            response["details"]["phishtank"] = phishtank_result
            
            if gsb_result.get("listed"):
                response["listed"] = True
                response["sources"].append("google_safe_browsing")
            response["details"]["google_safe_browsing"] = gsb_result
            
            if vt_result.get("listed"):
                response["listed"] = True
                response["sources"].append("virustotal")
            response["details"]["virustotal"] = vt_result
    
    except Exception as e:
        logger.error(f"Error checking reputation: {e}")
        response["error"] = str(e)
    
    return response
