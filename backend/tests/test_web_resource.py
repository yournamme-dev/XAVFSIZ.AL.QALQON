from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import web_resource_scan
from app.services.web_resource_scan import scan_web_resource


client = TestClient(app)
H = {'X-Guest-Session': 'test-web-resource-guest'}


class _FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/redirect':
            self.send_response(302)
            self.send_header('Location', '/headers')
            self.end_headers()
            return
        self.send_response(200)
        if self.path == '/headers':
            self.send_header('Content-Security-Policy', "default-src 'self'")
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers()
        self.wfile.write(b'fixture')

    def log_message(self, *_args):
        return


@pytest.fixture
def fixture_server():
    server = ThreadingHTTPServer(('127.0.0.1', 0), _FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}'
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_https_and_security_headers_from_safe_mock(monkeypatch):
    class Response:
        status_code = 200
        headers = {
            'content-security-policy': "default-src 'self'",
            'x-content-type-options': 'nosniff',
            'x-frame-options': 'DENY',
            'referrer-policy': 'no-referrer',
            'strict-transport-security': 'max-age=31536000',
        }
        url = 'https://fixture.test/'
        history = []

    class Stream:
        def __enter__(self):
            return Response()

        def __exit__(self, *_args):
            return False

    class Client:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def stream(self, *_args, **_kwargs):
            return Stream()

    monkeypatch.setattr(web_resource_scan.httpx, 'Client', Client)
    result = scan_web_resource('https://fixture.test/')
    by_key = {item.key: item for item in result.evidence}
    assert result.scanner == 'web-resource'
    assert by_key['https'].status.value == 'ok'
    assert by_key['content-security-policy'].status.value == 'ok'
    assert by_key['strict_transport_security'].status.value == 'ok'
    assert result.risk.level.value == 'low'


def test_http_missing_headers_returns_warning_and_recommendation(fixture_server):
    response = client.post('/api/v1/scans/url', json={'url': fixture_server, 'network_checks': True}, headers=H)
    assert response.status_code == 200
    data = response.json()
    by_key = {item['key']: item for item in data['evidence']}
    assert data['scanner'] == 'web-resource'
    assert by_key['https']['status'] == 'warning'
    assert by_key['content-security-policy']['status'] == 'warning'
    assert any('Content-Security-Policy' in item for item in data['recommendations'])


def test_redirect_is_reported(fixture_server):
    response = client.post('/api/v1/scans/url', json={'url': f'{fixture_server}/redirect', 'network_checks': True}, headers=H)
    assert response.status_code == 200
    data = response.json()
    redirect = next(item for item in data['evidence'] if item['key'] == 'redirect')
    assert '1 ta redirect' in redirect['detail']


def test_web_resource_scan_is_saved_in_guest_history(fixture_server):
    response = client.post('/api/v1/scans/url', json={'url': f'{fixture_server}/headers', 'network_checks': True}, headers=H)
    assert response.status_code == 200
    scan_id = response.json()['scan_id']
    history = client.get('/api/v1/scans?scanner=web-resource', headers=H)
    assert history.status_code == 200
    assert any(item['id'] == scan_id for item in history.json())
