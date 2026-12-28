from fastapi.testclient import TestClient

from packsentinel_api.main import create_app
from packsentinel_core.config import Settings


def make_client() -> TestClient:
    return TestClient(create_app(Settings(_env_file=None)))  # type: ignore[call-arg]


def test_healthz_reports_ok_and_version() -> None:
    response = make_client().get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": "0.1.0"}
