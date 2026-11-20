from fastapi.testclient import TestClient
from app.main import app
client=TestClient(app)
def auth():
    r=client.post('/api/v1/auth/register',json={'email':'integration@example.com','password':'very-secure-123','display_name':'Integration'})
    if r.status_code==409:r=client.post('/api/v1/auth/login',json={'email':'integration@example.com','password':'very-secure-123'})
    return {'Authorization':'Bearer '+r.json()['access_token']}
def test_settings_roundtrip():
    h=auth();r=client.put('/api/v1/platform/settings/privacy',headers=h,json={'enabled':True,'value':'strict'});assert r.status_code==200
    r=client.get('/api/v1/platform/settings/privacy',headers=h);assert r.status_code==200 and r.json()['value']=='strict'
def test_api_key_lifecycle():
    h=auth();r=client.post('/api/v1/platform/api-keys',headers=h,json={'name':'CI key'});assert r.status_code==201 and r.json()['key'].startswith('xq_')
    kid=r.json()['id'];assert client.delete('/api/v1/platform/api-keys/'+kid,headers=h).status_code==204
def test_webhook_lifecycle():
    h=auth();r=client.post('/api/v1/platform/webhooks',headers=h,json={'url':'https://example.com/hook','event':'scan.completed'});assert r.status_code==201
    assert client.delete('/api/v1/platform/webhooks/'+r.json()['id'],headers=h).status_code==204
def test_monitoring_requires_guest_session_or_account():
    r=client.post('/api/v1/monitoring/targets',json={'target':'https://example.com','interval_minutes':60,'kind':'domain'});assert r.status_code==400

def test_cors_allows_guest_session_header():
    r=client.options('/api/v1/scans/message',headers={
        'Origin':'http://localhost:3000',
        'Access-Control-Request-Method':'POST',
        'Access-Control-Request-Headers':'content-type,x-guest-session',
    })
    assert r.status_code==200
    assert 'x-guest-session' in r.headers.get('access-control-allow-headers','').lower()

def test_guest_monitoring_lifecycle():
    h={'X-Guest-Session':'guest-monitoring-test'}
    r=client.post('/api/v1/monitoring/targets',headers=h,json={'target':'https://example.com','interval_minutes':60,'kind':'domain'})
    assert r.status_code==201
    tid=r.json()['id']
    r=client.get('/api/v1/monitoring/targets?kind=domain',headers=h)
    assert r.status_code==200 and any(x['id']==tid for x in r.json())
    r=client.post(f'/api/v1/monitoring/targets/{tid}/check',headers=h)
    assert r.status_code==200
    assert client.delete(f'/api/v1/monitoring/targets/{tid}',headers=h).status_code==204

def test_api_key_can_authenticate_scan_and_tracks_usage():
    h=auth()
    r=client.post('/api/v1/platform/api-keys',headers=h,json={'name':'Scanner key'})
    assert r.status_code==201
    raw=r.json()['key']; kid=r.json()['id']
    s=client.post('/api/v1/scans/message',headers={'X-API-Key':raw},json={'text':'Oddiy xavfsiz matn'})
    assert s.status_code==200
    keys=client.get('/api/v1/platform/api-keys',headers=h).json()
    row=next(x for x in keys if x['id']==kid)
    assert row['usage_count'] >= 1 and row['last_used_at']

def test_completion_chat_fallback():
    r=client.post('/api/v1/assistant/chat',json={'message':'phishing nima?'})
    assert r.status_code==200
    assert r.json()['answer']

def test_completion_billing_usage_requires_auth():
    assert client.get('/api/v1/billing/usage').status_code==401

def test_completion_malware_requires_auth():
    r=client.post('/api/v1/malware/detect',files={'file':('a.txt',b'hello','text/plain')})
    assert r.status_code==401
