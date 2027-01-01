import asyncio

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from packsentinel_api import health
from packsentinel_api.health import Check, get_readiness_checks
from packsentinel_api.main import create_app
from packsentinel_core import __version__
from packsentinel_core.config import Settings


def make_app() -> FastAPI:
    return create_app(Settings(_env_file=None))  # type: ignore[call-arg]


async def ok() -> None:
    return None


async def broken() -> None:
    raise ConnectionError("postgresql://user:secret@db:5432 refused")


async def hangs() -> None:
    await asyncio.sleep(60)


def client_with_checks(checks: dict[str, Check]) -> TestClient:
    app = make_app()
    app.dependency_overrides[get_readiness_checks] = lambda: checks
    return TestClient(app)


def test_healthz_reports_ok_and_version() -> None:
    response = TestClient(make_app()).get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}


def test_readyz_ok_when_all_dependencies_respond() -> None:
    response = client_with_checks({"postgres": ok, "redis": ok}).get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"postgres": "ok", "redis": "ok"}}


def test_readyz_503_and_no_secret_leak_when_dependency_fails() -> None:
    response = client_with_checks({"postgres": broken, "redis": ok}).get("/readyz")
    assert response.status_code == 503
    assert response.json()["checks"] == {"postgres": "fail", "redis": "ok"}
    assert "secret" not in response.text


def test_readyz_times_out_slow_dependency(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health, "CHECK_TIMEOUT_SECONDS", 0.05)
    response = client_with_checks({"postgres": ok, "redis": hangs}).get("/readyz")
    assert response.status_code == 503
    assert response.json()["checks"]["redis"] == "fail"
