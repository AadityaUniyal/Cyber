import pytest
from pydantic import SecretStr

from packsentinel_core.config import Environment, Settings


def test_reads_prefixed_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PACKSENTINEL_REDIS_URL", "redis://cache:6379/1")
    assert Settings(_env_file=None).redis_url == "redis://cache:6379/1"  # type: ignore[call-arg]


def test_secrets_are_not_printed() -> None:
    assert "packsentinel-dev-secret" not in repr(Settings(_env_file=None))  # type: ignore[call-arg]


def test_production_refuses_dev_defaults() -> None:
    settings = Settings(_env_file=None, environment=Environment.PRODUCTION)  # type: ignore[call-arg]
    with pytest.raises(RuntimeError, match="Unsafe production configuration"):
        settings.assert_safe_for_production()


def test_production_accepts_real_secrets() -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        environment=Environment.PRODUCTION,
        database_url=SecretStr("postgresql+asyncpg://u:strong@db/ps"),
        s3_secret_key=SecretStr("a-real-secret"),
    )
    settings.assert_safe_for_production()
