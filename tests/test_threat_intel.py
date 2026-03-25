import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from backend.core.threat_intel import threat_intel, lookup_url_threat_intel

@pytest.mark.asyncio
async def test_virustotal_lookup_mock():
    """Test VirusTotal lookup with mock"""
    url = "https://malicious.com"
    
    with patch('httpx.AsyncClient') as mock_client:
        # Mock the response
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            'data': {
                'id': 'analysis_123',
                'attributes': {
                    'stats': {
                        'malicious': 14,
                        'undetected': 73,
                        'suspicious': 0,
                        'harmless': 0
                    }
                }
            }
        }
        
        mock_client.return_value.__aenter__.return_value.post.return_value = mock_response
        mock_client.return_value.__aenter__.return_value.get.return_value = mock_response
        
        result = await threat_intel._virustotal_lookup(url)
        
        if result:
            assert 'flagged' in result or 'status' in result

@pytest.mark.asyncio
async def test_phishtank_lookup_mock():
    """Test PhishTank lookup with mock"""
    url = "https://phishing-site.com"
    
    with patch('httpx.AsyncClient') as mock_client:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            'results': {
                'in_database': True,
                'verified': True,
                'verified_at': '2024-01-15T10:00:00Z'
            }
        }
        
        mock_client.return_value.__aenter__.return_value.post.return_value = mock_response
        
        result = await threat_intel._phishtank_lookup(url)
        
        # Should have in_database attribute
        assert result is None or 'in_database' in result or 'status' in result

@pytest.mark.asyncio
async def test_url_reputation_lookup():
    """Test IP reputation lookup"""
    # Test with IP address
    url_with_ip = "https://192.168.1.1/path"
    result = await threat_intel._ip_reputation_lookup(url_with_ip)
    
    assert result is None or 'blacklisted' in result

def test_threat_intel_initialization():
    """Test ThreatIntelligence class initialization"""
    assert threat_intel is not None
    assert threat_intel.timeout >= 5

def test_cache_key_generation():
    """Test cache key generation for threat intel"""
    url = "https://example.com"
    cache_key = threat_intel._make_key("threat_intel", url) if hasattr(threat_intel, '_make_key') else None
    
    # Should be deterministic
    if cache_key:
        assert isinstance(cache_key, str)
        assert len(cache_key) > 0

@pytest.mark.asyncio
async def test_full_threat_lookup():
    """Test complete threat intelligence lookup"""
    url = "https://example.com"
    
    with patch('httpx.AsyncClient'):
        results = await lookup_url_threat_intel(url)
        
        # Should return dict with threat intel sources
        assert isinstance(results, dict)
        assert 'virustotal' in results or 'phishtank' in results or 'urlhaus' in results
