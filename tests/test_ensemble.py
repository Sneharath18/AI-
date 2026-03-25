import pytest
from backend.core.ensemble import ensemble, compute_ensemble_verdict, build_model_scores_output

def test_ensemble_weights():
    """Test ensemble weights sum to 1.0"""
    total_weight = sum(ensemble.weights.values())
    # Should be close to 1.0 (allow for floating point error)
    assert 0.95 <= total_weight <= 1.05

def test_phishing_verdict():
    """Test ensemble correctly classifies high-risk as phishing"""
    scores = {
        'catboost': 0.85,
        'nlp': 0.90,
        'threat_intel': 0.75
    }
    
    final_score, verdict = ensemble.compute_verdict(scores)
    
    assert final_score >= 0.65
    assert verdict == 'phishing'

def test_safe_verdict():
    """Test ensemble correctly classifies low-risk as safe"""
    scores = {
        'catboost': 0.15,
        'nlp': 0.10,
        'threat_intel': 0.05
    }
    
    final_score, verdict = ensemble.compute_verdict(scores)
    
    assert final_score < 0.35
    assert verdict == 'safe'

def test_suspicious_verdict():
    """Test ensemble classifies medium-risk as suspicious"""
    scores = {
        'catboost': 0.50,
        'nlp': 0.45,
        'threat_intel': 0.40
    }
    
    final_score, verdict = ensemble.compute_verdict(scores)
    
    assert 0.35 <= final_score < 0.65
    assert verdict == 'suspicious'

def test_model_scores_generation():
    """Test model scores output generation"""
    model_scores = ensemble.build_model_scores(0.80, 0.70, 0.75)
    
    # Should have 5 models
    assert len(model_scores) == 5
    
    # Each should have score and label
    for model_name, model_info in model_scores.items():
        assert 'score' in model_info
        assert 'label' in model_info
        assert 0 <= model_info['score'] <= 1
        assert isinstance(model_info['label'], str)

@pytest.mark.asyncio
async def test_async_ensemble_verdict():
    """Test async ensemble voting"""
    scores = {
        'catboost': 0.75,
        'nlp': 0.70,
        'threat_intel': 0.80
    }
    
    final_score, verdict = await compute_ensemble_verdict(scores)
    
    assert 0 <= final_score <= 1
    assert verdict in ['phishing', 'suspicious', 'safe']

@pytest.mark.asyncio
async def test_async_model_scores():
    """Test async model scores generation"""
    model_scores = await build_model_scores_output(0.75, 0.70, 0.80)
    
    assert 'ensemble' in model_scores
    assert model_scores['ensemble']['score'] > 0
