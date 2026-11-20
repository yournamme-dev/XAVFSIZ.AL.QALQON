from fastapi.testclient import TestClient
from app.main import app
client=TestClient(app)
def test_provider_status():
    r=client.get('/api/v1/threat-intel/providers'); assert r.status_code==200; assert 'virustotal' in r.json()
def test_billing_safe_default():
    r=client.get('/api/v1/billing/plans'); assert r.status_code==200; assert r.json()['payments_enabled'] is False
def test_monitoring_validation():
    r=client.post('/api/v1/monitoring/targets',json={'target':'not-a-url','interval_minutes':60}); assert r.status_code==422
def test_auth_password_policy():
    r=client.post('/api/v1/auth/register',json={'email':'a@example.com','password':'short','display_name':'A'}); assert r.status_code==422
