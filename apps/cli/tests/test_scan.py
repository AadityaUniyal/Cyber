import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from packsentinel_cli import main
from packsentinel_cli.main import ExitCode, app, scan_exit_code
from packsentinel_cli.report import COMMENT_MARKER, md_escape, render_markdown, report_url

runner = CliRunner()
REG = "https://registry.npmjs.org"
SCAN_ID = "5f0c3a9e-1111-4222-8333-944455556666"


def write_lock(tmp_path: Path) -> Path:
    path = tmp_path / "package-lock.json"
    packages = {
        "": {"name": "app"},
        "node_modules/good": {"version": "1.0.0", "resolved": f"{REG}/good/-/good-1.0.0.tgz",
                              "integrity": "sha512-good"},
        "node_modules/devtool": {"version": "2.0.0", "resolved": f"{REG}/devtool/-/d-2.0.0.tgz",
                                 "dev": True},
        "node_modules/internal": {"version": "1.0.0",
                                  "resolved": "https://git.example.com/internal.tgz"},
    }  # fmt: skip
    path.write_text(json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8")
    return path


def item(name: str, verdict: str, **extra: Any) -> dict[str, Any]:
    base = {"name": name, "version": "1.0.0", "dev": False, "verdict": verdict,
            "reason": "risk score 5", "score": 5, "findings": []}  # fmt: skip
    return base | extra


def scan_body(verdict: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {v: 0 for v in ("allow", "pending", "warn", "error", "block")}
    for i in items:
        counts[i["verdict"]] += 1
    return {"id": SCAN_ID, "verdict": verdict, "counts": counts, "items": items,
            "policy": {"warn_threshold": 40, "block_threshold": 70}}  # fmt: skip


def mock_api(monkeypatch: pytest.MonkeyPatch, responses: list[dict[str, Any]]) -> list[Any]:
    calls: list[Any] = []
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, str(request.url), body))
        return httpx.Response(201 if request.method == "POST" else 200, json=responses.pop(0))

    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)
    )
    monkeypatch.setattr(main, "POLL_INTERVAL_SECONDS", 0)
    return calls


@pytest.mark.parametrize(
    ("verdict", "strict", "code"),
    [("allow", False, 0), ("warn", False, 0), ("warn", True, 1), ("block", False, 2),
     ("error", False, 3), ("pending", False, 3)],
)  # fmt: skip
def test_exit_codes(verdict: str, strict: bool, code: int) -> None:
    assert scan_exit_code(verdict, strict=strict) == code


def test_scan_sends_lockfile_and_polls_until_done(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_SHA", "abc1234")
    pending = scan_body("pending", [item("good", "pending")])
    done = scan_body("block", [item("good", "block", reason="risk score 90")])
    calls = mock_api(monkeypatch, [pending, done])
    result = runner.invoke(app, ["scan", str(write_lock(tmp_path)), "--api-url", "http://api.t"])
    assert result.exit_code == ExitCode.BLOCK
    method, url, body = calls[0]
    assert (method, url) == ("POST", "http://api.t/api/v1/scans")
    assert body["commit_sha"] == "abc1234"
    assert [p["name"] for p in body["packages"]] == ["devtool", "good"]
    assert body["packages"][1]["introduced_by"] == [] and body["packages"][1]["path"] == []
    assert body["unverifiable"][0]["reason"] == "resolved from git.example.com"
    assert calls[1][:2] == ("GET", f"http://api.t/api/v1/scans/{SCAN_ID}")
    assert "BLOCK" in result.stdout
    assert "risk score 90" in result.stdout


def test_prod_only_and_policy_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"block_threshold": 50, "min_release_age_hours": 24}))
    calls = mock_api(monkeypatch, [scan_body("allow", [item("good", "allow")])])
    args = ["scan", str(write_lock(tmp_path)), "--prod-only", "--policy", str(policy)]
    assert runner.invoke(app, args).exit_code == ExitCode.PASS
    body = calls[0][2]
    assert [p["name"] for p in body["packages"]] == ["good"]
    assert body["policy"]["block_threshold"] == 50


def test_extra_registry_host_is_trusted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = mock_api(monkeypatch, [scan_body("allow", [])])
    args = ["scan", str(write_lock(tmp_path)), "--registry-host", "git.example.com"]
    runner.invoke(app, args)
    assert calls[0][2]["unverifiable"] == []


def test_timeout_asks_for_a_final_verdict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pending = scan_body("pending", [item("good", "pending")])
    final = scan_body("error", [item("good", "error", reason="analysis did not finish in time")])
    calls = mock_api(monkeypatch, [pending, final])
    result = runner.invoke(app, ["scan", str(write_lock(tmp_path)), "--timeout", "0"])
    assert result.exit_code == ExitCode.ERROR
    assert calls[-1][1].endswith("?final=true")


def test_bad_policy_and_bad_lockfile_are_errors(tmp_path: Path) -> None:
    policy = tmp_path / "policy.json"
    policy.write_text('{"warn_threshold": 90, "block_threshold": 10}')
    lock = write_lock(tmp_path)
    assert runner.invoke(app, ["scan", str(lock), "--policy", str(policy)]).exit_code == 3
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    assert runner.invoke(app, ["scan", str(broken)]).exit_code == 3


def test_api_rejection_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(422, json={"detail": "bad"})

    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)
    )
    result = runner.invoke(app, ["scan", str(write_lock(tmp_path))])
    assert result.exit_code == ExitCode.ERROR
    assert "422" in result.stderr


def test_markdown_comment_lists_flagged_packages() -> None:
    finding = {"rule_id": "static.install_script_network", "severity": "high",
               "message": "install script downloads code"}  # fmt: skip
    scan = scan_body(
        "block",
        [item("@evil/pkg", "block", reason="risk score 92", findings=[finding]),
         item("fine", "allow")],
    )  # fmt: skip
    text = render_markdown(scan, web_url="https://ps.example/")
    assert text.startswith(COMMENT_MARKER)
    assert "Blocked" in text
    assert "[`@evil/pkg@1.0.0`](https://ps.example/packages/npm/@evil/pkg/1.0.0)" in text
    assert "static.install\\_script\\_network: install script downloads code" in text
    assert "fine@" not in text  # allowed packages stay out of the table


def test_reports_show_the_chain_that_installs_a_transitive_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flagged = item("qs", "warn", path=["express", "body-parser", "qs"])
    direct = item("lodash", "warn", path=["lodash"])
    scan = scan_body("warn", [flagged, direct])
    text = render_markdown(scan)
    via = md_escape("express > body-parser > qs")
    assert f"`qs@1.0.0`<br><sub>via {via}</sub>" in text
    assert "via lodash" not in text
    mock_api(monkeypatch, [scan])
    result = runner.invoke(app, ["scan", str(write_lock(tmp_path)), "--api-url", "http://api.t"])
    assert "via express > body-parser > qs" in result.stdout


def test_markdown_escapes_untrusted_text() -> None:
    assert md_escape("[x](http://evil) <img> | a\nb") == (
        "\\[x\\]\\(http://evil\\) \\<img\\> \\| a b"
    )
    assert md_escape("\x1b[31mred") == "\\[31mred"
    assert len(md_escape("x" * 500)) == 200


def test_report_links_need_a_web_url() -> None:
    assert report_url("", item("a", "warn")) is None
    assert report_url("https://w", {"name": "git-dep", "version": None}) is None


def test_comment_file_is_written_alongside_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mock_api(monkeypatch, [scan_body("warn", [item("good", "warn", reason="risk score 45")])])
    comment = tmp_path / "comment.md"
    args = ["scan", str(write_lock(tmp_path)), "--comment-file", str(comment)]
    result = runner.invoke(app, args)
    assert result.exit_code == ExitCode.PASS  # warn passes unless --strict
    assert "WARN" in result.stdout
    assert comment.read_text(encoding="utf-8").startswith(COMMENT_MARKER)


def test_scan_reads_a_pnpm_lockfile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lock = tmp_path / "pnpm-lock.yaml"
    lock.write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n  .:\n    dependencies:\n      good:\n"
        "        specifier: ^1\n        version: 1.0.0\n"
        "packages:\n  good@1.0.0:\n    resolution: {integrity: sha512-good}\n"
        "snapshots:\n  good@1.0.0: {}\n",
        encoding="utf-8",
    )
    calls = mock_api(monkeypatch, [scan_body("allow", [item("good", "allow")])])
    result = runner.invoke(app, ["scan", str(lock)])
    assert result.exit_code == ExitCode.PASS, result.output
    sent = calls[0][2]["packages"]
    assert sent == [
        {"name": "good", "version": "1.0.0", "integrity": "sha512-good", "dev": False,
         "introduced_by": ["good"], "path": ["good"]}
    ]  # fmt: skip
