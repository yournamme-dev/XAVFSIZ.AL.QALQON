from fastapi.testclient import TestClient
from app.main import app
client=TestClient(app)
def test_https_url_returns_evidence():
    r=client.post("/api/v1/scans/url",json={"url":"https://example.com/path"}); assert r.status_code==200; data=r.json(); assert data["scanner"]=="url"; assert 0<=data["risk"]["score"]<=100; assert len(data["evidence"])>=5
def test_suspicious_url_scores_above_clean():
    clean=client.post("/api/v1/scans/url",json={"url":"https://example.com/"}).json(); bad=client.post("/api/v1/scans/url",json={"url":"http://verify-account-update.example.net/login"}).json(); assert bad["risk"]["score"]>clean["risk"]["score"]
def test_non_http_scheme_rejected_by_schema():
    r=client.post("/api/v1/scans/url",json={"url":"ftp://example.com/a"}); assert r.status_code==422

def test_url_with_credentials_is_rejected():
    r = client.post("/api/v1/scans/url", json={"url": "https://user:pass@example.com/"})
    assert r.status_code == 422


def test_invalid_port_returns_422_not_500():
    r = client.post("/api/v1/scans/url", json={"url": "https://example.com:99999/"})
    assert r.status_code == 422


def test_extra_request_fields_are_rejected():
    r = client.post("/api/v1/scans/url", json={"url": "https://example.com/", "unexpected": True})
    assert r.status_code == 422
    assert r.json()["code"] == "validation_error"
