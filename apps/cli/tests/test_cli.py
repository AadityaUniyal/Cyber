import httpx
import pytest
from typer.testing import CliRunner

from packsentinel_cli import main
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


def mock_api(monkeypatch: pytest.MonkeyPatch, responses: list[dict[str, object]]) -> list[str]:
    """Serve the analyze POST and then each queued GET response in order."""
    calls: list[str] = []
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.raw_path.decode()}")
        return httpx.Response(200 if request.method == "GET" else 202, json=responses.pop(0))

    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)
    )
    monkeypatch.setattr(main, "POLL_INTERVAL_SECONDS", 0)
    return calls


def test_analyze_polls_until_fetched(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = mock_api(
        monkeypatch,
        [
            {"ingest_status": "pending"},
            {"ingest_status": "pending"},
            {"ingest_status": "fetched", "size_bytes": 2048, "previous_version": "1.2.0"},
        ],
    )
    result = runner.invoke(app, ["analyze", "npm:@scope/pkg@1.3.0", "--api-url", "http://api.test"])
    assert result.exit_code == 0, result.stdout
    assert calls[0] == "POST /api/v1/packages/npm/%40scope%2Fpkg/1.3.0/analyze"
    assert calls[1:] == ["GET /api/v1/packages/npm/%40scope%2Fpkg/1.3.0"] * 2
    assert "2,048 bytes" in result.stdout
    assert "1.2.0" in result.stdout


def test_analyze_error_status_exits_3(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_api(monkeypatch, [{"ingest_status": "error", "ingest_error": "integrity_mismatch"}])
    result = runner.invoke(app, ["analyze", "npm:demo@1.0.0", "--api-url", "http://api.test"])
    assert result.exit_code == ExitCode.ERROR
    assert "integrity_mismatch" in result.stdout


def test_analyze_rejects_bad_reference_without_calling_api(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = mock_api(monkeypatch, [])
    result = runner.invoke(app, ["analyze", "npm:../../etc@1.0.0"])
    assert result.exit_code == ExitCode.ERROR
    assert calls == []
