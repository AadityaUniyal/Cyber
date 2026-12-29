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
        database_url=SecretStr("postgresql+psycopg://u:strong@db/ps"),
        s3_secret_key=SecretStr("a-real-secret"),
        auth_required=True,
    )
    settings.assert_safe_for_production()


@pytest.mark.parametrize("scheme", ["postgres", "postgresql", "postgresql+psycopg"])
def test_database_urls_get_the_psycopg_driver(scheme: str) -> None:
    url = f"{scheme}://u:pw@db.internal:5432/ps"
    settings = Settings(_env_file=None, database_url=SecretStr(url))  # type: ignore[call-arg]
    assert (
        settings.database_url.get_secret_value() == "postgresql+psycopg://u:pw@db.internal:5432/ps"
    )


def test_filesystem_store_needs_no_s3_secret_in_production() -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        environment=Environment.PRODUCTION,
        database_url=SecretStr("postgres://u:strong@db/ps"),
        artifact_store="filesystem",
        artifact_dir="/srv/artifacts",
        auth_required=True,
    )
    settings.assert_safe_for_production()


def test_filesystem_store_requires_a_directory() -> None:
    with pytest.raises(ValueError, match="ARTIFACT_DIR"):
        Settings(_env_file=None, artifact_store="filesystem")  # type: ignore[call-arg]


def test_production_refuses_unauthenticated_api() -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        environment=Environment.PRODUCTION,
        database_url=SecretStr("postgresql+psycopg://u:strong@db/ps"),
        s3_secret_key=SecretStr("a-real-secret"),
    )
    with pytest.raises(RuntimeError, match="AUTH_REQUIRED"):
        settings.assert_safe_for_production()


def test_dev_registry_is_off_by_default_and_normalized() -> None:
    assert Settings(_env_file=None).dev_registry_url is None  # type: ignore[call-arg]
    settings = Settings(_env_file=None, dev_registry_url="http://verdaccio:4873/")  # type: ignore[call-arg]
    assert settings.dev_registry_url == "http://verdaccio:4873"


@pytest.mark.parametrize(
    "url", ["ftp://verdaccio", "http://user:pw@verdaccio:4873", "http://verdaccio:4873/npm"]
)
def test_dev_registry_must_be_a_bare_http_origin(url: str) -> None:
    with pytest.raises(ValueError, match="dev_registry_url"):
        Settings(_env_file=None, dev_registry_url=url)  # type: ignore[call-arg]


def test_dev_registry_scope_is_validated() -> None:
    with pytest.raises(ValueError, match="scope"):
        Settings(_env_file=None, dev_registry_scope="demo")  # type: ignore[call-arg]


def test_production_refuses_a_dev_registry() -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        environment=Environment.PRODUCTION,
        database_url=SecretStr("postgresql+psycopg://u:strong@db/ps"),
        s3_secret_key=SecretStr("a-real-secret"),
        dev_registry_url="http://verdaccio:4873",
    )
    with pytest.raises(RuntimeError, match="DEV_REGISTRY_URL"):
        settings.assert_safe_for_production()


def test_production_refuses_a_weak_sandbox_runtime() -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        environment=Environment.PRODUCTION,
        database_url=SecretStr("postgresql+psycopg://u:strong@db/ps"),
        s3_secret_key=SecretStr("a-real-secret"),
        sandbox_allow_weak_runtime=True,
    )
    with pytest.raises(RuntimeError, match="SANDBOX_ALLOW_WEAK_RUNTIME"):
        settings.assert_safe_for_production()


def test_sandbox_is_off_and_gvisor_by_default() -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert (settings.sandbox_enabled, settings.sandbox_runtime) == (False, "runsc")
    assert settings.sandbox_allow_weak_runtime is False
