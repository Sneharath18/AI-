import pytest
from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)

def test_health_check():
    """Test health check endpoint"""
    response = client.get("/health")
    assert response.status_code == 200
    assert "status" in response.json()

@pytest.mark.asyncio
async def test_scan_url():
    """Test URL scanning endpoint"""
    payload = {
        "input": "https://paypal-secure.xyz/verify",
        "input_type": "url",
        "modules": {
            "url_features": True,
            "nlp": False,
            "threat_intel": False,
            "hyperlinks": True,
            "screenshot": False,
            "html_dom": False
        }
    }
    response = client.post("/api/scan", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "scan_id" in data
    assert "verdict" in data
    assert "confidence" in data

@pytest.mark.asyncio
async def test_scan_email():
    """Test email scanning endpoint"""
    payload = {
        "input": "Click here to verify your PayPal account: https://paypal-secure.xyz",
        "input_type": "email",
        "email_subject": "Urgent: Verify Your Account",
        "modules": {
            "url_features": False,
            "nlp": True,
            "threat_intel": False,
            "hyperlinks": False,
            "screenshot": False,
            "html_dom": False
        }
    }
    response = client.post("/api/scan", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert "verdict" in data


@pytest.mark.asyncio
async def test_scan_trusted_domain_not_risky():
    """Trusted domains should not be marked risky without strong evidence."""
    payload = {
        "input": "https://www.google.com/accounts/login",
        "input_type": "url",
        "modules": {
            "url_features": True,
            "nlp": False,
            "threat_intel": False,
            "hyperlinks": True,
            "screenshot": False,
            "html_dom": False,
        },
    }
    response = client.post("/api/scan", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data.get("classification") in ["SAFE", "SUSPICIOUS"]
    assert data.get("classification") != "RISKY"

@pytest.mark.asyncio
async def test_dashboard_stats():
    """Test dashboard statistics endpoint"""
    response = client.get("/api/dashboard/stats")
    assert response.status_code == 200
    data = response.json()
    assert "scans_today" in data
    assert "phishing_detected" in data
    assert "accuracy" in data
    assert "retraining" in data
    assert "last_status" in data["retraining"]

@pytest.mark.asyncio
async def test_history():
    """Test history retrieval endpoint"""
    response = client.get("/api/history?page=1&limit=10")
    assert response.status_code == 200
    data = response.json()
    assert "page" in data
    assert "items" in data
