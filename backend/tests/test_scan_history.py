from fastapi.testclient import TestClient
from app.main import app
client=TestClient(app)
def test_scan_is_persisted_and_listed():
    h={'X-Guest-Session':'test-guest-history'}; made=client.post('/api/v1/scans/url',json={'url':'https://example.com/persist'},headers=h); assert made.status_code==200
    rows=client.get('/api/v1/scans?limit=10',headers=h); assert rows.status_code==200
    assert any(x['id']==made.json()['scan_id'] for x in rows.json())
def test_history_limit_validation():
    assert client.get('/api/v1/scans?limit=0').status_code==422
