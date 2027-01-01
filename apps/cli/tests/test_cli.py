import httpx
import pytest
from typer.testing import CliRunner

from packsentinel_cli import main
from packsentinel_cli.main import ExitCode, app
from packsentinel_core import __version__

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"packsentinel {__version__}"


def test_health_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_get(url: str, timeout: float) -> httpx.Response:
        assert url == "http://api.test/healthz"
        return httpx.Response(
            200, json={"status": "ok", "version": "1.0.0"}, request=httpx.Request("GET", url)
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    result = runner.invoke(app, ["health", "--api-url", "http://api.test/"])
    assert result.exit_code == 0
    assert "API ok (1.0.0)" in result.stdout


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


FINDING = {
    "rule_id": "static.env_harvest",
    "weight": 25,
    "severity": "high",
    "message": "Serializes process.env",
    "file_path": "setup.js",
    "line": 3,
    "evidence": "JSON.stringify(process.env)",
}


def done(verdict: str, score: int, findings: list[dict[str, object]]) -> dict[str, object]:
    analysis = {"status": "done", "verdict": verdict, "score": score, "findings": findings}
    return {"ingest_status": "fetched", "artifact_key": "k", "analysis": analysis}


def test_analyze_polls_until_analysis_is_done(monkeypatch: pytest.MonkeyPatch) -> None:
    fetched = {"ingest_status": "fetched", "size_bytes": 2048, "previous_version": "1.2.0"}
    calls = mock_api(
        monkeypatch,
        [
            {"ingest_status": "pending"},
            {"ingest_status": "pending"},
            {**fetched, "artifact_key": "k", "analysis": None},
            {**done("allow", 0, []), **fetched},
        ],
    )
    result = runner.invoke(app, ["analyze", "npm:@scope/pkg@1.3.0", "--api-url", "http://api.test"])
    assert result.exit_code == 0, result.stdout
    assert calls[0] == "POST /api/v1/packages/npm/%40scope%2Fpkg/1.3.0/analyze"
    assert calls[1:] == ["GET /api/v1/packages/npm/%40scope%2Fpkg/1.3.0"] * 3
    assert "2,048 bytes" in result.stdout
    assert "1.2.0" in result.stdout
    assert "ALLOW (score 0/100)" in result.stdout


@pytest.mark.parametrize(
    ("verdict", "code"),
    [("allow", ExitCode.PASS), ("warn", ExitCode.WARN), ("block", ExitCode.BLOCK)],
)
def test_analyze_exit_code_follows_verdict(
    monkeypatch: pytest.MonkeyPatch, verdict: str, code: ExitCode
) -> None:
    mock_api(monkeypatch, [done(verdict, 50, [FINDING])])
    result = runner.invoke(app, ["analyze", "npm:demo@1.0.0", "--api-url", "http://api.test"])
    assert result.exit_code == code
    assert "static.env_harvest" in result.stdout
    assert "setup.js:3" in result.stdout
    assert "> JSON.stringify(process.env)" in result.stdout


def test_analyze_waits_for_analysis_of_refused_archive(monkeypatch: pytest.MonkeyPatch) -> None:
    refused = {"ingest_status": "error", "ingest_error": "unsafe_archive.path_traversal"}
    unsafe = {**FINDING, "rule_id": "static.unsafe_archive", "file_path": None, "line": None}
    mock_api(
        monkeypatch,
        [{**refused, "artifact_key": "k"}, {**done("block", 70, [unsafe]), **refused}],
    )
    result = runner.invoke(app, ["analyze", "npm:demo@1.0.0", "--api-url", "http://api.test"])
    assert result.exit_code == ExitCode.BLOCK
    assert "static.unsafe_archive" in result.stdout


def test_analyze_failed_analysis_exits_3(monkeypatch: pytest.MonkeyPatch) -> None:
    failed: dict[str, object] = {
        "status": "error",
        "verdict": "error",
        "score": None,
        "findings": [],
    }
    mock_api(monkeypatch, [{"ingest_status": "fetched", "artifact_key": "k", "analysis": failed}])
    result = runner.invoke(app, ["analyze", "npm:demo@1.0.0", "--api-url", "http://api.test"])
    assert result.exit_code == ExitCode.ERROR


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


def test_analyze_shows_baseline_and_dampeners(monkeypatch: pytest.MonkeyPatch) -> None:
    trust = {
        **FINDING,
        "rule_id": "meta.established_package",
        "weight": -15,
        "message": "Established package",
    }
    data = done("allow", 10, [FINDING, trust])
    data["analysis"]["baseline_version"] = "0.9.0"  # type: ignore[index]
    mock_api(monkeypatch, [data])
    result = runner.invoke(app, ["analyze", "npm:demo@1.0.0", "--api-url", "http://api.test"])
    assert result.exit_code == ExitCode.PASS
    assert "compared with    0.9.0" in result.stdout
    assert "[trust   ] meta.established_package" in result.stdout


def test_api_key_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str | None] = []
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization"))
        return httpx.Response(202, json=done("allow", 0, []))

    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)
    )
    key = "psk_" + "k" * 40
    monkeypatch.setenv("PACKSENTINEL_API_KEY", key)
    runner.invoke(app, ["analyze", "npm:left-pad@1.3.0", "--no-wait"])
    monkeypatch.delenv("PACKSENTINEL_API_KEY")
    runner.invoke(app, ["analyze", "npm:left-pad@1.3.0", "--no-wait"])
    assert seen == [f"Bearer {key}", None]
