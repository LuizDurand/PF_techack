import asyncio
import os
from pathlib import Path
from dotenv import load_dotenv
from pydantic import BaseModel
from typing import Dict, Any, Optional, List
from functools import partial
from concurrent.futures import ThreadPoolExecutor

from .url_features import extract_features
from .whois_utils import get_whois_age_days
from .ssl_utils import fetch_ssl_info
from .content_analyzer import analyze_html
from .redirect_checker import check_redirects
from .model import score_with_model, get_model
from .reputation import check_reputation
from .screenshot import capture_screenshot, init_screenshot_cleanup
from .config import ENABLE_SCREENSHOTS, SCREENSHOT_TIMEOUT
import logging

# Load environment variables for API keys
load_dotenv()

# Thread pool for running sync functions
thread_pool = ThreadPoolExecutor()

# Configure logging
logger = logging.getLogger(__name__)

async def run_in_threadpool(func, *args, **kwargs):
    """Run a sync function in the thread pool"""
    return await asyncio.get_event_loop().run_in_executor(
        thread_pool, 
        partial(func, *args, **kwargs)
    )

class AnalysisResult(BaseModel):
    """Full URL analysis result with all features and signals"""
    url: str
    score: int  # 0-100
    label: str  # "safe" | "suspicious" | "malicious"
    features: Dict[str, Any]
    signals: Dict[str, Any]
    screenshot: Optional[Dict[str, Any]] = None
    reputation: Dict[str, Any]
    explanation: List[str]  # List of reasons for the score

def _generate_explanation(score: int, features: dict, signals: dict, reputation: dict) -> List[str]:
    """Generate human-readable explanation for the analysis result"""
    reasons = []
    
    # Add high-impact findings first
    if reputation.get("listed"):
        sources = reputation.get("sources", [])
        if sources:
            reasons.append(f"URL is listed as malicious in {', '.join(sources)}")
    
    # Add domain age concerns
    age = signals.get("whois_age_days")
    if age is not None:
        if age < 30:
            reasons.append(f"Domain is very new (registered {age} days ago)")
        elif age < 180:
            reasons.append(f"Domain is relatively new (registered {age} days ago)")
    
    # Add URL characteristic findings
    url_len = features.get("url_len", 0)
    if url_len > 100:
        reasons.append("URL is unusually long")
    
    if features.get("has_ip_as_host"):
        reasons.append("URL uses an IP address instead of a domain name")
    
    n_subdomains = features.get("n_subdomains", 0)
    if n_subdomains >= 3:
        reasons.append(f"URL has an unusually high number of subdomains ({n_subdomains})")
    
    if features.get("sus_chars", 0) > 0:
        reasons.append("URL contains suspicious characters")
    
    # Add redirect findings
    redirects = signals.get("redirects", {})
    n_redirects = redirects.get("n_redirects")
    if n_redirects and n_redirects > 2:
        reasons.append(f"URL has suspicious number of redirects ({n_redirects})")
    
    # Add HTML content findings
    html = signals.get("html", {})
    if html.get("has_login") and html.get("asks_sensitive"):
        reasons.append("Page asks for sensitive information")
    elif html.get("has_login"):
        reasons.append("Page contains login forms")
    
    # Add SSL findings
    ssl = signals.get("ssl", {})
    if ssl:
        # Check if SSL data exists and is valid
        if not ssl.get("issuer"):
            reasons.append("Invalid or missing SSL certificate")
        elif ssl.get("days_left") is not None and ssl.get("days_left") < 30:
            reasons.append(f"SSL certificate expires soon ({ssl.get('days_left')} days left)")
    else:
        reasons.append("No SSL certificate (HTTP only)")
    
    # If no specific issues found but score is high
    if not reasons and score > 50:
        reasons.append("Multiple minor issues detected")
    elif not reasons:
        reasons.append("No significant issues detected")
    
    return reasons

async def analyze_url(url: str) -> AnalysisResult:
    """
    Analyze a URL for phishing indicators using multiple detection methods
    
    Args:
        url: The URL to analyze
    
    Returns:
        AnalysisResult object containing analysis details and score
    """
    # Extract basic URL features (run in thread pool since it's CPU-bound)
    features = await run_in_threadpool(extract_features, url)
    
    # Run essential checks concurrently
    whois_age, ssl_info, redirects, html_analysis, reputation_data = await asyncio.gather(
        run_in_threadpool(get_whois_age_days, url),
        run_in_threadpool(fetch_ssl_info, url),
        run_in_threadpool(check_redirects, url),
        run_in_threadpool(analyze_html, url),
        check_reputation(url)
    )
    
    # Screenshot capture (controlled by config.ENABLE_SCREENSHOTS)
    if ENABLE_SCREENSHOTS:
        try:
            screenshot_data = await capture_screenshot(url, timeout=SCREENSHOT_TIMEOUT)
        except Exception as e:
            logger.warning(f"Screenshot capture failed for {url}: {str(e)}")
            screenshot_data = {
                "success": False,
                "error": f"Screenshot capture failed: {str(e)}",
                "preview": None
            }
    else:
        screenshot_data = {
            "success": False,
            "error": "Screenshot capture disabled in configuration (to enable, set ENABLE_SCREENSHOTS=True in src/config.py)",
            "preview": None
        }
    
    # Combine all signals
    signals = {
        "whois_age_days": whois_age,
        "ssl": ssl_info,
        "redirects": redirects,
        "html": html_analysis
    }
    
    # Get combined score from ML model and heuristics
    score = score_with_model(url, features, signals, reputation_data)
    
    # Determine label based on score
    # 0-20: Safe, 21-40: Suspicious, 41+: Danger
    if score <= 20:
        label = "safe"
    elif score <= 40:
        label = "suspicious"
    else:
        label = "danger"
    
    # Generate explanation for the analysis
    explanation = _generate_explanation(score, features, signals, reputation_data)
    
    # Create full result object
    result = AnalysisResult(
        url=url,
        score=score,
        label=label,
        features=features,
        signals=signals,
        screenshot=screenshot_data,
        reputation=reputation_data,
        explanation=explanation
    )
    
    return result

def init_detector():
    """Initialize the phishing detector components"""
    # Initialize ML model
    get_model()
    
    # Start screenshot cleanup thread
    init_screenshot_cleanup()
    
    # Create cache directory if needed
    cache_dir = Path(__file__).parent / "cache"
    if not cache_dir.exists():
        os.makedirs(cache_dir)
