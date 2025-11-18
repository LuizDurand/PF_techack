import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
import os
from pathlib import Path

MODEL_PATH = Path(__file__).parent / "model_weights" / "phishing_model.joblib"

def create_feature_vector(features, signals):
    """Convert features and signals into a vector for ML model"""
    feature_vector = [
        features.get("url_len", 0) / 100,  # Normalized URL length
        features.get("n_subdomains", 0) / 3,  # Normalized subdomain count
        1.0 if features.get("has_ip_as_host", False) else 0.0,
        features.get("numbers_in_domain", 0) / 5,  # Normalized number count
        features.get("sus_chars", 0) / 5,  # Normalized suspicious char count
        
        # Whois age - use 0 for unknown age
        min(1.0, signals.get("whois_age_days", 0) / 365) if signals.get("whois_age_days") is not None else 0.0,
        
        # Redirects - normalized count
        min(1.0, signals.get("redirects", {}).get("n_redirects", 0) / 3) if signals.get("redirects", {}).get("n_redirects") is not None else 0.0,
        
        # Reputation
        1.0 if signals.get("reputation", {}).get("listed", False) else 0.0,
        
        # HTML features
        1.0 if signals.get("html", {}).get("has_login", False) else 0.0,
        1.0 if signals.get("html", {}).get("asks_sensitive", False) else 0.0
    ]
    return np.array(feature_vector).reshape(1, -1)

class PhishingModel:
    def __init__(self):
        self.model = None
        if not MODEL_PATH.parent.exists():
            os.makedirs(MODEL_PATH.parent)
        self._load_or_create_model()

    def _load_or_create_model(self):
        """Load existing model or create and train a new one if not found"""
        if MODEL_PATH.exists():
            try:
                self.model = joblib.load(MODEL_PATH)
                return
            except:
                pass
        
        # Create and train a new model with some initial examples
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        
        # Training data: [feature_vector, label]
        X_train = np.array([
            # Benign examples
            [0.2, 0, 0, 0, 0, 0.8, 0, 0, 0, 0],  # Short URL, old domain
            [0.3, 0.33, 0, 0, 0, 0.9, 0, 0, 1, 0],  # Normal URL with login
            [0.4, 0.33, 0, 0, 0, 0.7, 1, 0, 0, 0],  # Normal URL with redirect
            
            # Phishing examples
            [0.8, 1.0, 1, 0.8, 0.8, 0.1, 0, 1, 1, 1],  # Long URL, IP host, new domain
            [0.6, 0.67, 0, 0.6, 0.6, 0.05, 1, 0, 1, 1],  # Suspicious URL with sensitive data
            [0.5, 1.0, 0, 0.4, 0.4, 0.02, 1, 1, 1, 1],  # Many subdomains, new domain
        ])
        
        y_train = np.array([0, 0, 0, 1, 1, 1])  # 0: benign, 1: phishing
        
        self.model.fit(X_train, y_train)
        joblib.dump(self.model, MODEL_PATH)

    def predict_proba(self, features, signals):
        """Predict probability of URL being phishing"""
        X = create_feature_vector(features, signals)
        return self.model.predict_proba(X)[0, 1]  # Return probability of phishing class

# Global model instance
_model = None

def get_model():
    """Get or create the phishing model"""
    global _model
    if _model is None:
        _model = PhishingModel()
    return _model

def heuristic_score(features, signals, reputation=None):
    """
    Heuristic scoring function based on multiple phishing indicators
    Score range: 0-100
    - 0-20: Safe
    - 21-40: Suspicious  
    - 41-100: Danger (likely phishing)
    """
    s = 0
    
    # URL-based features
    if features.get("has_ip_as_host", False):
        s += 20  # Using IP instead of domain is highly suspicious
    
    n_subdomains = features.get("n_subdomains", 0)
    if n_subdomains > 3:
        s += 5  # Excessive subdomains
    
    numbers_in_domain = features.get("numbers_in_domain", 0)
    s += min(numbers_in_domain * 2, 14)  # Up to 14 points for numbers
    
    if features.get("sus_chars", 0) > 0:
        s += 3  # Suspicious characters (hyphens, etc)
    
    if features.get("suspicious_tld", False):
        s += 10  # Suspicious TLD (.tk, .ml, .icu, etc)
    
    if features.get("dynamic_dns", False):
        s += 8  # Dynamic DNS providers
    
    # WHOIS age
    age = signals.get("whois_age_days")
    if age is not None:
        if age < 30:
            s += 15  # Very new domain
        elif age < 180:
            s += 8   # Relatively new domain
    
    # SSL/TLS
    ssl = signals.get("ssl", {})
    if ssl:
        if not ssl.get("issuer"):
            s += 10  # Invalid or missing certificate
    else:
        s += 10  # No HTTPS at all
    
    # Redirects
    redirects = signals.get("redirects", {})
    n_redirects = redirects.get("n_redirects")
    if n_redirects and n_redirects > 2:
        s += min(n_redirects * 3, 9)  # Multiple redirects suspicious
    
    # HTML content analysis
    html = signals.get("html", {})
    if html.get("has_login_form"):
        s += 5  # Login form present
    if html.get("asks_sensitive"):
        s += 12  # Asks for sensitive information
    if html.get("suspicious_js"):
        s += 8  # Suspicious JavaScript
    
    # Reputation (most important - can override everything)
    if reputation:
        if reputation.get("listed"):
            # If listed in any reputation service, score should be high
            sources = reputation.get("sources", [])
            if sources:
                s = max(s, 60)  # Ensure at least 60 (danger zone)
            
            # Check VirusTotal detections
            vt_details = reputation.get("details", {}).get("virustotal", {})
            if vt_details:
                stats = vt_details.get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                total_detections = malicious + suspicious
                
                if total_detections >= 5:
                    s = max(s, 70)  # Multiple engines detected = high danger
                elif total_detections >= 2:
                    s = max(s, 50)

    return int(max(0, min(100, s)))

def score_with_model(url, features, signals, reputation=None):
    """
    Score URL using both ML model and heuristics
    
    Args:
        url: URL being analyzed
        features: Extracted URL features
        signals: Analysis signals (whois, ssl, redirects, html)
        reputation: Reputation check results
    
    Returns:
        Combined score (0-100)
    """
    # Get ML model probability
    model = get_model()
    ml_prob = model.predict_proba(features, signals)
    
    # Get heuristic score (now includes reputation)
    heur_score = heuristic_score(features, signals, reputation)
    
    # Combine scores (40% ML, 60% heuristic)
    # Give more weight to heuristics as they include reputation data
    combined_score = int(0.4 * (ml_prob * 100) + 0.6 * heur_score)
    
    # If reputation is very bad, ensure danger zone
    if reputation and reputation.get("listed"):
        combined_score = max(combined_score, 45)  # At least danger threshold
    
    return max(0, min(100, combined_score))
