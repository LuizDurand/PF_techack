"""
PhishGuard Configuration
Configure features and behavior here
"""

# Feature Flags
ENABLE_SCREENSHOTS = False  # Set to True to enable screenshot capture (may cause Firefox issues)
ENABLE_WHOIS = True
ENABLE_SSL_CHECK = True
ENABLE_CONTENT_ANALYSIS = True
ENABLE_REDIRECT_CHECK = True
ENABLE_REPUTATION_CHECK = True

# Timeouts (in seconds)
SCREENSHOT_TIMEOUT = 5
WHOIS_TIMEOUT = 5
SSL_TIMEOUT = 5
CONTENT_TIMEOUT = 10
REDIRECT_TIMEOUT = 5
REPUTATION_TIMEOUT = 5

# Cache settings
CACHE_ENABLED = True
CACHE_DURATION = 3600  # 1 hour in seconds

# Screenshot settings (only used if ENABLE_SCREENSHOTS = True)
SCREENSHOT_MAX_RETRIES = 1  # Reduced from 3 to avoid hanging
SCREENSHOT_DRIVER = "firefox"  # or "chrome"
SCREENSHOT_HEADLESS = True

# Analysis thresholds
SUSPICIOUS_SCORE_THRESHOLD = 30
MALICIOUS_SCORE_THRESHOLD = 70

# Brand similarity threshold (%)
BRAND_SIMILARITY_THRESHOLD = 70

# Database
DATABASE_PATH = "urls.db"
MAX_HISTORY_SIZE = 1000

# API Keys (set in .env file or environment variables)
# PHISHTANK_API_KEY = ""
# GOOGLE_SAFE_BROWSING_KEY = ""
# VIRUSTOTAL_API_KEY = ""
