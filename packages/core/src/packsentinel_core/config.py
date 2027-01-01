"""Runtime configuration, read from environment variables prefixed with ``PACKSENTINEL_``.

Secrets never have real defaults: the defaults below only work with the local
Docker Compose stack, and ``Settings.assert_safe_for_production`` refuses them.
"""

import re
from enum import StrEnum
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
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
    # "filesystem" keeps verified tarballs in artifact_dir instead of S3. For single-host
    # demos without object storage; the directory may be ephemeral, since tarballs can be
    # fetched again and are verified against the registry hash each time.
    artifact_store: Literal["s3", "filesystem"] = "s3"
    artifact_dir: str | None = None  # required with "filesystem"; created private (0700)

    # Only these registry hosts may ever be fetched from (threat model T6: SSRF).
    allowed_registry_hosts: list[str] = Field(default_factory=lambda: ["registry.npmjs.org"])

    # A local registry for the CI-gate demo (examples/demo-gate). Only packages in
    # ``dev_registry_scope`` are fetched from it, plain HTTP and a port are allowed for its
    # host alone, and production refuses to start with it set.
    dev_registry_url: str | None = None
    dev_registry_scope: str = "@packsentinel-demo"

    # Dynamic analysis (docs/adr/0004). Off unless a sandbox worker is deployed. Untrusted
    # code runs only under gVisor (runsc). sandbox_allow_weak_runtime lets the local demo
    # run its benign fixtures (dev_registry_scope only) under plain runc; refused in
    # production.
    sandbox_enabled: bool = False
    sandbox_runtime: str = "runsc"
    sandbox_allow_weak_runtime: bool = False
    sandbox_image: str = "packsentinel-sandbox-npm"
    sinkhole_image: str = "packsentinel-sinkhole"
    sandbox_timeout_seconds: int = Field(default=180, ge=30, le=900)

    # Require an API key on every endpoint but the health checks. Off for local
    # development and the demo; production refuses to start with it off.
    auth_required: bool = False
    # Requests per minute per API key (per client address when anonymous). 0 disables.
    rate_limit_per_minute: int = Field(default=600, ge=0)
    # How often the beat scheduler checks seen versions against OSV MAL- advisories.
    # 0 disables the check.
    osv_check_minutes: int = Field(default=60, ge=0)
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])
    # Secret that derives the Ed25519 key signing scan attestations (attestation.py).
    # Unset: attestations are not offered. Give it to the API only, never the dashboard.
    signing_seed: SecretStr | None = None

    @model_validator(mode="after")
    def _filesystem_store_needs_a_dir(self) -> "Settings":
        if self.artifact_store == "filesystem" and not self.artifact_dir:
            raise ValueError("PACKSENTINEL_ARTIFACT_DIR is required with the filesystem store")
        return self

    @field_validator("database_url", mode="before")
    @classmethod
    def _psycopg_driver(cls, value: object) -> object:
        """Hosting platforms hand out ``postgres://`` URLs; SQLAlchemy needs the driver."""
        raw = value.get_secret_value() if isinstance(value, SecretStr) else value
        if isinstance(raw, str):
            for scheme in ("postgres://", "postgresql://"):
                if raw.startswith(scheme):
                    return "postgresql+psycopg://" + raw[len(scheme) :]
        return value

    @field_validator("dev_registry_url")
    @classmethod
    def _plain_origin(cls, value: str | None) -> str | None:
        if not value:
            return None
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("dev_registry_url must be an http(s) URL")
        if parts.username or parts.password or parts.path not in {"", "/"}:
            raise ValueError("dev_registry_url must be a bare origin, e.g. http://verdaccio:4873")
        return value.rstrip("/")

    @field_validator("dev_registry_scope")
    @classmethod
    def _scope(cls, value: str) -> str:
        if not re.fullmatch(r"@[a-z0-9][a-z0-9._-]*", value):
            raise ValueError("dev_registry_scope must look like @scope")
        return value

    def assert_safe_for_production(self) -> None:
        """Fail fast if production is started with development credentials."""
        if self.environment is not Environment.PRODUCTION:
            return
        problems = []
        if self.database_url.get_secret_value() == _DEV_DB_URL:
            problems.append("PACKSENTINEL_DATABASE_URL uses the development default")
        if self.artifact_store == "s3" and self.s3_secret_key.get_secret_value() == _DEV_S3_SECRET:
            problems.append("PACKSENTINEL_S3_SECRET_KEY uses the development default")
        if self.dev_registry_url:
            problems.append("PACKSENTINEL_DEV_REGISTRY_URL must not be set in production")
        if not self.auth_required:
            problems.append("PACKSENTINEL_AUTH_REQUIRED must be true in production")
        if self.sandbox_allow_weak_runtime:
            problems.append("PACKSENTINEL_SANDBOX_ALLOW_WEAK_RUNTIME must not be set in production")
        if problems:
            raise RuntimeError("Unsafe production configuration: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.assert_safe_for_production()
    return settings
