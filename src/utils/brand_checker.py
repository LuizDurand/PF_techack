"""Brand similarity checker using Levenshtein distance"""
from difflib import SequenceMatcher
import tldextract
from typing import List, Dict

# Common target brands for phishing
KNOWN_BRANDS = {
    # Banking
    'itau.com.br': {'name': 'Itaú', 'category': 'banking'},
    'bradesco.com.br': {'name': 'Bradesco', 'category': 'banking'},
    'santander.com.br': {'name': 'Santander', 'category': 'banking'},
    'bb.com.br': {'name': 'Banco do Brasil', 'category': 'banking'},
    'caixa.gov.br': {'name': 'Caixa', 'category': 'banking'},
    
    # Tech
    'google.com': {'name': 'Google', 'category': 'tech'},
    'facebook.com': {'name': 'Facebook', 'category': 'tech'},
    'microsoft.com': {'name': 'Microsoft', 'category': 'tech'},
    'apple.com': {'name': 'Apple', 'category': 'tech'},
    'amazon.com': {'name': 'Amazon', 'category': 'tech'},
    
    # Payment
    'paypal.com': {'name': 'PayPal', 'category': 'payment'},
    'mercadopago.com': {'name': 'Mercado Pago', 'category': 'payment'},
    'picpay.com': {'name': 'PicPay', 'category': 'payment'},
}

def calculate_domain_similarity(domain1: str, domain2: str) -> float:
    """Calculate similarity ratio between two domains"""
    # Remove TLD for comparison
    d1 = tldextract.extract(domain1).domain
    d2 = tldextract.extract(domain2).domain
    
    return SequenceMatcher(None, d1, d2).ratio()

def check_brand_similarity(url: str, threshold: float = 0.75) -> Dict:
    """
    Check URL against known brands for potential typosquatting
    Returns dict with similarity info and risk score
    """
    try:
        ext = tldextract.extract(url)
        domain = f"{ext.domain}.{ext.suffix}"
        
        matches = []
        max_similarity = 0.0
        matched_brand = None
        
        # Check against each known brand
        for brand_domain, brand_info in KNOWN_BRANDS.items():
            similarity = calculate_domain_similarity(domain, brand_domain)
            
            if similarity > threshold and similarity < 1.0:  # Exclude exact matches
                matches.append({
                    'brand': brand_info['name'],
                    'similarity': similarity,
                    'category': brand_info['category']
                })
                
                if similarity > max_similarity:
                    max_similarity = similarity
                    matched_brand = brand_info['name']
        
        # Calculate risk score based on highest similarity
        risk_score = max_similarity if max_similarity > threshold else 0.0
        
        return {
            "similar_brands": matches,
            "highest_similarity": max_similarity,
            "matched_brand": matched_brand,
            "risk_score": risk_score,
            "is_typosquatting": len(matches) > 0
        }
        
    except Exception as e:
        return {
            "similar_brands": [],
            "highest_similarity": 0.0,
            "matched_brand": None,
            "risk_score": 0.0,
            "is_typosquatting": False,
            "error": str(e)
        }