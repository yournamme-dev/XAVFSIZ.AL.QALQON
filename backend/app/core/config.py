from functools import lru_cache
from typing import Literal
from urllib.parse import parse_qs, urlparse

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "XAVFSIZ DA QALQON API"
    app_version: str = "1.0.0"
    environment: Literal["development", "test", "staging", "production"] = "development"
    api_v1_prefix: str = "/api/v1"
    frontend_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    database_url: str = "postgresql+psycopg://postgres:postgres@127.0.0.1:5432/xavfsiz_da_qalqon"
    redis_url: str = "redis://localhost:6379/0"
    secret_key: str = Field(default="dev-only-change-me", min_length=16)
    request_timeout_seconds: float = Field(default=8.0, gt=0, le=60)
    max_redirects: int = Field(default=5, ge=0, le=10)
    max_url_length: int = Field(default=2048, ge=256, le=8192)
    enable_network_url_checks: bool = False
    trusted_hosts: str = "localhost,127.0.0.1,testserver"
    forwarded_allow_ips: str | None = None
    openai_api_key: str | None = None
    openai_model: str = "gpt-4o-mini"
    clamav_host: str | None = None
    clamav_port: int = 3310
    yara_rules_path: str | None = None
    sandbox_api_url: str | None = None
    sandbox_api_key: str | None = None
    stripe_secret_key: str | None = None
    stripe_webhook_secret: str | None = None
    stripe_pro_price_id: str | None = None
    stripe_team_price_id: str | None = None
    virustotal_api_key: str | None = None
    google_safe_browsing_api_key: str | None = None
    abuseipdb_api_key: str | None = None

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", case_sensitive=False
    )

    @property
    def cors_origins(self) -> list[str]:
        return [item.strip().rstrip("/") for item in self.frontend_origins.split(",") if item.strip()]

    @property
    def allowed_hosts(self) -> list[str]:
        return [item.strip() for item in self.trusted_hosts.split(",") if item.strip()]

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        if self.environment != "production":
            return self

        if self.secret_key in {"dev-only-change-me", "replace-with-a-long-random-secret"} or len(self.secret_key) < 32:
            raise ValueError("Production SECRET_KEY must be a long random value.")

        origins = self.cors_origins
        if not origins or any(origin == "*" or not origin.startswith("https://") for origin in origins):
            raise ValueError("Production FRONTEND_ORIGINS must contain HTTPS origins only.")

        hosts = self.allowed_hosts
        if not hosts or any(host in {"*", "localhost", "127.0.0.1", "testserver"} for host in hosts):
            raise ValueError("Production TRUSTED_HOSTS must contain explicit backend hostnames only.")

        database = urlparse(self.database_url)
        sslmode = parse_qs(database.query).get("sslmode", [""])[0].lower()
        if database.scheme not in {"postgresql", "postgresql+psycopg"} or sslmode not in {"require", "verify-ca", "verify-full"}:
            raise ValueError("Production PostgreSQL requires sslmode=require or a stricter TLS mode.")

        redis = urlparse(self.redis_url)
        if redis.scheme not in {"redis", "rediss"} or redis.hostname in {None, "localhost", "127.0.0.1", "::1"}:
            raise ValueError("Production distributed rate limiting requires a managed Redis URL.")

        if not self.forwarded_allow_ips or self.forwarded_allow_ips.strip() == "*":
            raise ValueError("Production FORWARDED_ALLOW_IPS must be explicit and must not be '*'.")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
