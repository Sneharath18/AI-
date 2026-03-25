import pytest
import numpy as np
from backend.core.feature_extractor import feature_extractor

@pytest.mark.asyncio
async def test_url_feature_extraction():
    """Test extraction of 41 URL features"""
    url = "https://paypal-secure.xyz/login?redirect=https://evil.com"
    
    features = await feature_extractor.extract_url_features(url)
    
    # Check that all major features are present
    assert "url_length" in features
    assert "domain_length" in features
    assert "has_ip_address" in features
    assert "url_entropy" in features
    assert "digit_ratio" in features
    assert "special_char_ratio" in features
    assert "typosquat_distance" in features
    assert "ssl_valid" in features
    
    # Validate feature types
    assert isinstance(features["url_length"], int)
    assert isinstance(features["has_ip_address"], bool)
    assert isinstance(features["digit_ratio"], float)

@pytest.mark.asyncio
async def test_hyperlink_feature_extraction():
    """Test extraction of 10 hyperlink features"""
    url = "https://example.com"
    
    features = await feature_extractor.extract_hyperlink_features(url)
    
    # Check for hyperlink features
    assert "internal_links" in features
    assert "external_links" in features
    assert "empty_anchors" in features
    assert "iframe_count" in features
    assert "cross_domain_resource_count" in features
    
    # Validate types
    assert isinstance(features["internal_links"], int)
    assert isinstance(features["external_links"], int)
    assert isinstance(features["empty_anchors"], int)

@pytest.mark.asyncio
async def test_typosquat_detection():
    """Test typosquat detection for known brands"""
    url = "https://paypa1.com"  # Typosquat of paypal
    
    features = await feature_extractor.extract_url_features(url)
    
    # Should detect typosquat
    assert features.get("typosquat_distance") is not None
    if features.get("typosquat_distance") is not None:
        assert features["typosquat_distance"] <= 2
        if features.get("typosquat_match"):
            assert features["typosquat_match"]["brand"] in feature_extractor.top_brands

@pytest.mark.asyncio
async def test_suspicious_keywords_detection():
    """Test suspicious keywords detection"""
    url = "https://bank-login.xyz/verify-account-now"
    
    features = await feature_extractor.extract_url_features(url)
    
    # Should detect suspicious keywords
    keywords = features.get("suspicious_keywords", [])
    assert len(keywords) > 0
    assert any(kw in feature_extractor.suspicious_keywords for kw in keywords)

def test_entropy_calculation():
    """Test Shannon entropy calculation"""
    # Low entropy string
    low_entropy = calculate_entropy("aaaa")
    
    # High entropy string
    high_entropy = calculate_entropy("abcd1234!@#$")
    
    assert low_entropy < high_entropy

def calculate_entropy(s: str) -> float:
    """Helper entropy calculation"""
    from backend.utils.url_utils import calculate_entropy
    return calculate_entropy(s)
