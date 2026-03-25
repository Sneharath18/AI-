import pytest
import numpy as np
from backend.core.ml_pipeline import ml_pipeline, FEATURE_NAMES

def test_model_initialization():
    """Test that model is initialized"""
    assert ml_pipeline.model is not None
    assert ml_pipeline.scaler is not None

def test_feature_vector_extraction():
    """Test feature vector extraction"""
    url_features = {
        'url_length': 100,
        'domain_length': 20,
        'has_ip_address': False,
        'url_entropy': 3.5,
        'digit_ratio': 0.1,
        'special_char_ratio': 0.05,
        'dot_count': 3,
        'slash_count': 3,
        'subdomain_count': 2,
        'tld_risk_score': 0.5
    }
    
    hyperlink_features = {
        'internal_links': 10,
        'external_links': 5,
        'cross_domain_resource_count': 3
    }
    
    feature_vector = ml_pipeline.extract_feature_vector(url_features, hyperlink_features)
    
    # Check vector shape
    assert feature_vector.shape == (1, len(FEATURE_NAMES))
    
    # Check that values are numeric
    assert np.all(np.isfinite(feature_vector))

def test_prediction_output():
    """Test prediction returns valid probability"""
    url_features = {
        'url_length': 100,
        'domain_length': 20,
        'has_ip_address': True,  # Red flag
        'url_entropy': 3.5,
        'digit_ratio': 0.3,
        'special_char_ratio': 0.15,
        'dot_count': 5,
        'slash_count': 4,
        'subdomain_count': 4,
        'tld_risk_score': 0.9,  # High risk
        'domain_age_days': 2  # Very new
    }
    
    hyperlink_features = {}
    
    feature_vector = ml_pipeline.extract_feature_vector(url_features, hyperlink_features)
    confidence, label = ml_pipeline.predict(feature_vector)
    
    # Confidence should be between 0 and 1
    assert 0 <= confidence <= 1
    
    # Label should be 0 or 1
    assert label in [0, 1]
    
    # With multiple red flags, should predict phishing (label=1)
    assert label == 1

def test_feature_names_list():
    """Test feature names list"""
    feature_names = ml_pipeline.get_feature_names()
    
    # Should have 41 features
    assert len(feature_names) == 41
    
    # Should contain expected features
    assert 'url_length' in feature_names
    assert 'domain_age_days' in feature_names
    assert 'ssl_valid' in feature_names

@pytest.mark.asyncio
async def test_async_prediction():
    """Test async prediction wrapper"""
    from backend.core.ml_pipeline import predict_url
    
    url_features = {'url_length': 150, 'domain_age_days': 5}
    hyperlink_features = {}
    
    confidence, label = await predict_url(url_features, hyperlink_features)
    
    assert 0 <= confidence <= 1
    assert label in [0, 1]
