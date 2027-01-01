import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from packsentinel_eval import guarddog, popular, report
from packsentinel_eval.harness import Result
from packsentinel_eval.samples import Label


def raw(sid: str, out: dict[str, Any] | None, rc: int = 0) -> dict[str, Any]:
    return {
        "id": sid,
        "seconds": 1.5,
        "rc": rc,
        "stdout": "" if out is None else json.dumps(out),
        "stderr": "boom",
    }


def scan_out(results: dict[str, Any], label: str = guarddog.NO_RISK) -> dict[str, Any]:
    return {
        "issues": sum(len(v) for v in results.values() if v),
        "errors": {},
        "results": results,
        "risk_score": {"label": label, "score": 0.0},
    }


def test_summarize_scan_keeps_matched_rules_and_risk_label() -> None:
    out = scan_out({"capability-process-spawn": [{}], "threat-x": [{}], "quiet": {}}, "high")
    rec = guarddog.summarize_scan(raw("npm:a@1", out))
    assert rec == {
        "id": "npm:a@1",
        "seconds": 1.5,
        "issues": 2,
        "rules": ["capability-process-spawn", "threat-x"],
        "risk_label": "high",
        "risk_score": 0.0,
        "error": None,
    }


def test_summarize_scan_marks_unreadable_and_empty_runs_as_errors() -> None:
    assert "issues" not in guarddog.summarize_scan(raw("npm:a@1", None, rc=2))
    empty = {"issues": 0, "errors": {"download-package": "no network"}, "results": {}}
    rec = guarddog.summarize_scan(raw("npm:b@1", empty))
    assert "issues" not in rec and rec["error"] == "download-package: no network"


def test_scan_mounts_cache_read_only_offline_and_feeds_container_paths(tmp_path: Path) -> None:
    seen: dict[str, Any] = {}

    def fake(cmd: list[str], stdin: str) -> Iterator[str]:
        seen["cmd"], seen["stdin"] = cmd, stdin
        yield json.dumps(raw("npm:a@1", scan_out({}))) + "\n"
        yield "\n"

    out = guarddog.scan([("npm:a@1", tmp_path / "sha512-ab.tgz")], tmp_path, run=fake)
    assert seen["stdin"] == "npm:a@1\t/pkgs/sha512-ab.tgz\n"
    assert seen["cmd"][4:6] == ["--network", "none"]
    assert f"{tmp_path.resolve()}:/pkgs:ro" in seen["cmd"]
    assert out[0]["id"] == "npm:a@1"


def test_targets_skip_uncached_and_use_result_ids(tmp_path: Path) -> None:
    present = "sha512-" + "A" * 86 + "=="
    missing = "sha512-" + "B" * 86 + "=="
    manifest = {
        "entries": [
            {"name": "a", "version": "1.0.0", "integrity": present},
            {"name": "b", "version": "2.0.0", "integrity": missing},
        ]
    }

    popular.cache_path(tmp_path, present).write_bytes(b"x")
    assert [sid for sid, _ in guarddog.targets(manifest, tmp_path)] == ["npm:a@1.0.0"]


def result(sid: str, score: int, seconds: float = 0.1) -> Result:
    return Result(
        id=sid,
        label=Label.BENIGN,
        source="popular",
        group=sid,
        pattern="",
        score=score,
        verdict="allow",
        has_install_script=False,
        has_previous=True,
        seconds=seconds,
    )


def test_report_compares_on_packages_both_tools_scanned() -> None:
    data = {
        "version": "3.2.0",
        "image": "img@sha256:0",
        "samples": [
            {"id": "npm:a@1", "seconds": 2.0, "issues": 1, "rules": ["capability-process-spawn"],
             "risk_label": guarddog.NO_RISK, "risk_score": 0.0, "error": None},
            {"id": "npm:b@1", "seconds": 4.0, "issues": 1, "rules": ["threat-x"],
             "risk_label": "medium", "risk_score": 5.0, "error": None},
            {"id": "npm:c@1", "seconds": 9.0, "error": "exit 2"},
        ],
    }  # fmt: skip
    results = [result("npm:a@1", 45), result("npm:b@1", 0), result("npm:c@1", 90)]
    text = "\n".join(report._guarddog_section(data, results))
    assert "could not scan 1 package(s)" in text
    assert "| PackSentinel, warn (score 40+) | 1 of 2 | 50.0% |" in text
    assert "| PackSentinel, block (score 70+) | 0 of 2 | 0.0% |" in text
    assert "| GuardDog, any finding | 2 of 2 | 100.0% |" in text
    assert "| GuardDog, any `threat-*` rule | 1 of 2 | 50.0% |" in text
    assert "| GuardDog, risk label above none | 1 of 2 | 50.0% |" in text
    assert report._guarddog_section(None, results) == []
