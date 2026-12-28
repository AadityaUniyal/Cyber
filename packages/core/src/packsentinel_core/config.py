"""Runtime configuration, read from environment variables prefixed with ``PACKSENTINEL_``.

Secrets never have real defaults: the defaults below only work with the local
Docker Compose stack, and ``Settings.assert_safe_for_production`` refuses them.
"""

from enum import StrEnum
from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Environment(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


_DEV_DB_URL = "postgresql+psycopg://packsentinel:packsentinel@localhost:5432/packsentinel"
_DEV_S3_SECRET = "packsentinel-dev-secret"  # noqa: S105 - local-only default, refused in prod


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PACKSENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Environment = Environment.DEVELOPMENT
    log_level: str = "INFO"

    database_url: SecretStr = SecretStr(_DEV_DB_URL)
    redis_url: str = "redis://localhost:6379/0"

    s3_endpoint_url: str = "http://localhost:8333"
    s3_access_key: str = "packsentinel"
    s3_secret_key: SecretStr = SecretStr(_DEV_S3_SECRET)
    s3_bucket: str = "packsentinel-artifacts"

    # Only these registry hosts may ever be fetched from (threat model T6: SSRF).
    allowed_registry_hosts: list[str] = Field(default_factory=lambda: ["registry.npmjs.org"])

    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])

    def assert_safe_for_production(self) -> None:
        """Fail fast if production is started with development credentials."""
        if self.environment is not Environment.PRODUCTION:
            return
        problems = []
        if self.database_url.get_secret_value() == _DEV_DB_URL:
            problems.append("PACKSENTINEL_DATABASE_URL uses the development default")
        if self.s3_secret_key.get_secret_value() == _DEV_S3_SECRET:
            problems.append("PACKSENTINEL_S3_SECRET_KEY uses the development default")
        if problems:
            raise RuntimeError("Unsafe production configuration: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.assert_safe_for_production()
    return settings
