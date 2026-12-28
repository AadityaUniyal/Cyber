import httpx
import pytest
from typer.testing import CliRunner

from packsentinel_cli.main import ExitCode, app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == "packsentinel 0.1.0"


def test_health_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_get(url: str, timeout: float) -> httpx.Response:
        assert url == "http://api.test/healthz"
        return httpx.Response(
            200, json={"status": "ok", "version": "0.1.0"}, request=httpx.Request("GET", url)
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    result = runner.invoke(app, ["health", "--api-url", "http://api.test/"])
    assert result.exit_code == 0
    assert "API ok (0.1.0)" in result.stdout


def test_health_unreachable_exits_with_error_code(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_get(url: str, timeout: float) -> httpx.Response:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(httpx, "get", fake_get)
    result = runner.invoke(app, ["health", "--api-url", "http://api.test"])
    assert result.exit_code == ExitCode.ERROR
