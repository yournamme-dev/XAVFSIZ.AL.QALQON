import hashlib
import time
from dataclasses import dataclass
from uuid import uuid4

from fastapi import Request
from redis.asyncio import Redis
from redis.exceptions import RedisError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from app.core.config import get_settings


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = (request.headers.get("x-request-id") or "").strip()[:128] or str(uuid4())
        request.state.request_id = request_id
        started = time.perf_counter()

        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - started) * 1000

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Process-Time-ms"] = f"{elapsed_ms:.2f}"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'; base-uri 'self'"
        if get_settings().environment == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


@dataclass(frozen=True)
class RateLimitPolicy:
    name: str
    limit: int
    window_seconds: int
    concurrency: int = 0


_POLICIES = (
    ("/auth/login", RateLimitPolicy("auth-login", 12, 60)),
    ("/auth/register", RateLimitPolicy("auth-register", 6, 60)),
    ("/scans/file", RateLimitPolicy("file-scan", 10, 60, 2)),
    ("/scans/url", RateLimitPolicy("url-scan", 30, 60)),
    ("/scans/message", RateLimitPolicy("message-scan", 60, 60)),
    ("/scans/email", RateLimitPolicy("email-scan", 60, 60)),
    ("/scans/universal", RateLimitPolicy("universal-scan", 30, 60)),
    ("/assistant/explain", RateLimitPolicy("ai-explain", 20, 60)),
    ("/assistant/chat", RateLimitPolicy("ai-chat", 20, 60)),
    ("/malware/detect", RateLimitPolicy("malware-detect", 5, 60, 1)),
    ("/malware/yara", RateLimitPolicy("malware-yara", 5, 60, 1)),
    ("/malware/sandbox", RateLimitPolicy("malware-sandbox", 3, 60, 1)),
)

_ACQUIRE_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
if count > tonumber(ARGV[1]) then return -1 end
local concurrency = tonumber(ARGV[3])
if concurrency > 0 then
  local active = redis.call('INCR', KEYS[2])
  if active == 1 then redis.call('EXPIRE', KEYS[2], ARGV[2]) end
  if active > concurrency then
    redis.call('DECR', KEYS[2])
    return -2
  end
end
return count
"""

_RELEASE_SCRIPT = """
local value = tonumber(redis.call('GET', KEYS[1]) or '0')
if value <= 1 then redis.call('DEL', KEYS[1]) else redis.call('DECR', KEYS[1]) end
return 1
"""


class DistributedRateLimitMiddleware(BaseHTTPMiddleware):
    """Redis-backed limits for public scans, AI, malware, and auth endpoints."""

    def __init__(self, app):
        super().__init__(app)
        settings = get_settings()
        self.environment = settings.environment
        self.redis_url = settings.redis_url
        self.redis: Redis | None = None

    @staticmethod
    def _policy(path: str, method: str) -> RateLimitPolicy | None:
        if method != "POST":
            return None
        normalized = path.rstrip("/")
        for suffix, policy in _POLICIES:
            if normalized.endswith(suffix):
                return policy
        return None

    @staticmethod
    def _identity(request: Request) -> str:
        client = request.client.host if request.client else "unknown"
        guest = (request.headers.get("x-guest-session") or "").strip()
        authorization = (request.headers.get("authorization") or "").strip()
        principal = authorization or guest or "anonymous"
        principal_hash = hashlib.sha256(principal.encode("utf-8")).hexdigest()[:32]
        return f"{client}:{principal_hash}"

    async def _redis_client(self) -> Redis:
        if self.redis is None:
            self.redis = Redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_connect_timeout=0.75,
                socket_timeout=0.75,
            )
        return self.redis

    async def dispatch(self, request: Request, call_next):
        policy = self._policy(request.url.path, request.method)
        if policy is None or self.environment in {"development", "test"}:
            return await call_next(request)

        redis = await self._redis_client()
        digest = hashlib.sha256(self._identity(request).encode("utf-8")).hexdigest()
        base = f"xq:ratelimit:{policy.name}:{digest}"
        acquired = False
        try:
            result = await redis.eval(
                _ACQUIRE_SCRIPT,
                2,
                f"{base}:rate",
                f"{base}:concurrency",
                policy.limit,
                policy.window_seconds,
                policy.concurrency,
            )
            if result == -1:
                return JSONResponse(
                    {"detail": "So‘rovlar limiti oshdi."},
                    status_code=429,
                    headers={"Retry-After": str(policy.window_seconds)},
                )
            if result == -2:
                return JSONResponse(
                    {"detail": "Bir vaqtdagi so‘rovlar limiti oshdi."},
                    status_code=429,
                    headers={"Retry-After": "5"},
                )
            acquired = policy.concurrency > 0
            return await call_next(request)
        except RedisError:
            if self.environment == "production":
                return JSONResponse(
                    {"detail": "Rate limiting xizmati vaqtincha mavjud emas."},
                    status_code=503,
                    headers={"Retry-After": "30"},
                )
            return await call_next(request)
        finally:
            if acquired:
                try:
                    await redis.eval(_RELEASE_SCRIPT, 1, f"{base}:concurrency")
                except RedisError:
                    pass


# Keep the old import name available for compatibility with existing integrations.
AuthRateLimitMiddleware = DistributedRateLimitMiddleware
