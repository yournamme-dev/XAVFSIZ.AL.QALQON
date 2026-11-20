from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_phase9_history_contains_multiple_scanner_types_and_detail_fields():
    guest = {"X-Guest-Session": "phase9-history-matrix"}
    created = [
        client.post("/api/v1/scans/url", json={"url": "https://example.com/history"}, headers=guest).json(),
        client.post("/api/v1/scans/message", json={"text": "Oddiy xabar"}, headers=guest).json(),
        client.post(
            "/api/v1/scans/email",
            json={"sender": "info@example.org", "subject": "Salom", "body": "Yig‘ilish ertaga."},
            headers=guest,
        ).json(),
    ]
    rows = client.get("/api/v1/scans?limit=100", headers=guest).json()
    assert {row["scanner"] for row in rows} >= {"url", "message", "email"}
    detail = client.get(f"/api/v1/scans/{created[0]['scan_id']}", headers=guest)
    assert detail.status_code == 200
    body = detail.json()
    assert {"evidence", "recommendations", "limitations"} <= body.keys()
    assert body["id"] == created[0]["scan_id"]


def test_phase9_dashboard_statistics_can_be_derived_from_real_history():
    guest = {"X-Guest-Session": "phase9-dashboard-stats"}
    client.post("/api/v1/scans/message", json={"text": "Darhol login va parol yuboring"}, headers=guest)
    client.post("/api/v1/scans/message", json={"text": "Oddiy salom"}, headers=guest)
    rows = client.get("/api/v1/scans?limit=100", headers=guest).json()
    counts = {level: sum(row["risk_level"] == level for row in rows) for level in {row["risk_level"] for row in rows}}
    assert sum(counts.values()) == len(rows)
    assert len(rows) == 2
    assert sum(row["risk_score"] for row in rows) / len(rows) >= 0


def test_phase9_guest_history_does_not_cross_session_boundary():
    first = {"X-Guest-Session": "phase9-guest-a"}
    second = {"X-Guest-Session": "phase9-guest-b"}
    created = client.post("/api/v1/scans/message", json={"text": "guest scope"}, headers=first).json()
    assert any(row["id"] == created["scan_id"] for row in client.get("/api/v1/scans", headers=first).json())
    assert not any(row["id"] == created["scan_id"] for row in client.get("/api/v1/scans", headers=second).json())
