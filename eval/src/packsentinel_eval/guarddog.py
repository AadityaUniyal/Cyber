"""Baseline: Datadog GuardDog on the same frozen benign releases (docs/11, RQ4 comparison).

GuardDog is an open-source malicious-package scanner (Semgrep and YARA rules over the
source, plus metadata rules). It runs from its official container image, offline
(``--network none``), over the tarballs the ``fetch`` step already cached, so both tools
see the same bytes. One container scans every package in turn; the time per package is
the wall time of one ``guarddog npm scan`` process, measured inside the container.

Local scans get no registry metadata, so GuardDog's metadata rules (typosquatting,
maintainer e-mail domains and the like) do not run. Only its source rules are compared.
The output is committed JSON so the numbers can be rechecked without re-running.
"""

import json
import subprocess
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packsentinel_eval import popular

IMAGE = "ghcr.io/datadog/guarddog:latest"
NO_RISK = "no_risks_detected"

# Runs inside the image: reads "id<TAB>path" lines, prints one JSON line per package.
_RUNNER = r"""
import json, subprocess, sys, time
for line in sys.stdin:
    sid, path = line.strip().split("\t")
    start = time.perf_counter()
    p = subprocess.run(
        ["guarddog", "npm", "scan", path, "--no-sandbox", "--output-format", "json"],
        capture_output=True, text=True,
    )
    seconds = time.perf_counter() - start
    print(json.dumps({"id": sid, "seconds": round(seconds, 3), "rc": p.returncode,
                      "stdout": p.stdout, "stderr": p.stderr[-500:]}), flush=True)
"""

Runner = Callable[[list[str], str], Iterator[str]]


def docker_runner(cmd: list[str], stdin: str) -> Iterator[str]:
    with subprocess.Popen(  # noqa: S603 - the docker command built in scan()
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8"
    ) as proc:
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("docker pipes not opened")
        proc.stdin.write(stdin)
        proc.stdin.close()
        yield from proc.stdout


def summarize_scan(raw: dict[str, Any]) -> dict[str, Any]:
    """Keep what the report needs from one GuardDog run: rules that matched, its own risk
    label, and whether the scan itself failed."""
    record: dict[str, Any] = {"id": raw["id"], "seconds": raw["seconds"]}
    try:
        out = json.loads(raw["stdout"])
    except (json.JSONDecodeError, TypeError):
        return {**record, "error": f"exit {raw['rc']}: {raw.get('stderr', '').strip()[-200:]}"}
    errors = "; ".join(f"{k}: {v}" for k, v in (out.get("errors") or {}).items()) or None
    if not out.get("results"):  # no rule ran, e.g. the archive could not be read
        return {**record, "error": errors or "no rule results"}
    risk = out.get("risk_score") or {}
    return {
        **record,
        "issues": int(out.get("issues") or 0),
        "rules": sorted(rule for rule, hits in (out.get("results") or {}).items() if hits),
        "risk_label": risk.get("label", NO_RISK),
        "risk_score": risk.get("score", 0.0),
        "error": errors,
    }


def targets(manifest: dict[str, Any], cache: Path) -> Iterator[tuple[str, Path]]:
    """The scored release of each popular entry (not its previous version), as the id
    the PackSentinel results use."""
    for entry in manifest["entries"]:
        path = popular.cache_path(cache, entry["integrity"])
        if path.exists():
            yield f"npm:{entry['name']}@{entry['version']}", path


def scan(
    items: Iterable[tuple[str, Path]],
    cache: Path,
    image: str = IMAGE,
    run: Runner = docker_runner,
) -> list[dict[str, Any]]:
    lines = "".join(f"{sid}\t/pkgs/{path.name}\n" for sid, path in items)
    cmd = [
        "docker", "run", "--rm", "-i", "--network", "none",
        "-v", f"{cache.resolve()}:/pkgs:ro",
        "--entrypoint", "python", image, "-c", _RUNNER,
    ]  # fmt: skip
    return [summarize_scan(json.loads(line)) for line in run(cmd, lines) if line.strip()]


def write(samples: list[dict[str, Any]], image_ref: str, version: str, out: Path) -> None:
    data = {
        "tool": "guarddog",
        "version": version,
        "image": image_ref,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "command": "guarddog npm scan <tarball> --no-sandbox --output-format json",
        "samples": samples,
    }
    out.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")


@dataclass(frozen=True)
class Summary:
    scanned: int
    errors: int
    any_issue: int
    threat: int
    risk_flagged: int
    seconds: list[float]
    rules: Counter[str]


def summarize(data: dict[str, Any]) -> Summary:
    ok = [s for s in data["samples"] if "issues" in s]
    return Summary(
        scanned=len(ok),
        errors=len(data["samples"]) - len(ok),
        any_issue=sum(s["issues"] > 0 for s in ok),
        threat=sum(any(not r.startswith("capability-") for r in s["rules"]) for s in ok),
        risk_flagged=sum(s["risk_label"] != NO_RISK for s in ok),
        seconds=sorted(s["seconds"] for s in ok),
        rules=Counter(rule for s in ok for rule in s["rules"]),
    )
