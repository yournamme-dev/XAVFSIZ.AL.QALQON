import asyncio
from types import SimpleNamespace

import pytest

from app.core.config import Settings
from app.core.middleware import DistributedRateLimitMiddleware


def _production_settings(**overrides):
    values = {
        "_env_file": None,
        "environment": "production",
        "app_version": "1.0.0",
        "frontend_origins": "https://frontend.example",
        "trusted_hosts": "api.example",
        "database_url": "postgresql+psycopg://user:password@db.example:5432/app?sslmode=require",
        "redis_url": "rediss://redis.example:6379/0",
        "secret_key": "x" * 64,
        "forwarded_allow_ips": "10.0.0.10/32",
    }
    values.update(overrides)
    return Settings(**values)


def test_production_settings_require_tls_and_explicit_proxy_trust():
    assert _production_settings().environment == "production"

    with pytest.raises(ValueError, match="PostgreSQL"):
        _production_settings(database_url="postgresql+psycopg://user:password@db.example:5432/app")

    with pytest.raises(ValueError, match="FORWARDED_ALLOW_IPS"):
        _production_settings(forwarded_allow_ips="*")


def test_production_settings_reject_local_cors_and_redis_defaults():
    with pytest.raises(ValueError, match="FRONTEND_ORIGINS"):
        _production_settings(frontend_origins="http://localhost:3000")

    with pytest.raises(ValueError, match="Redis"):
        _production_settings(redis_url="redis://localhost:6379/0")


def test_rate_limit_policy_covers_expensive_public_endpoints():
    assert DistributedRateLimitMiddleware._policy("/api/v1/scans/url", "POST").name == "url-scan"
    assert DistributedRateLimitMiddleware._policy("/api/v1/scans/file", "POST").concurrency == 2
    assert DistributedRateLimitMiddleware._policy("/api/v1/assistant/chat", "POST").name == "ai-chat"
    assert DistributedRateLimitMiddleware._policy("/api/v1/malware/yara", "POST").name == "malware-yara"
    assert DistributedRateLimitMiddleware._policy("/api/v1/scans/url", "GET") is None


def test_rate_limit_returns_429_when_redis_denies_request():
    class DenyingRedis:
        async def eval(self, *_args):
            return -1

    middleware = DistributedRateLimitMiddleware(lambda *_args: None)
    middleware.environment = "production"
    middleware.redis = DenyingRedis()
    request = SimpleNamespace(
        method="POST",
        url=SimpleNamespace(path="/api/v1/scans/url"),
        client=SimpleNamespace(host="203.0.113.10"),
        headers={"x-guest-session": "guest-test"},
    )

    async def call_next(_request):
        raise AssertionError("rate-limited request reached the endpoint")

    response = asyncio.run(middleware.dispatch(request, call_next))
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "60"
