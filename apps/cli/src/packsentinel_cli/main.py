"""``packsentinel`` CLI. Exit codes follow docs/09-api-design.md:

0 pass, 1 warn, 2 block, 3 error. ``scan`` exits 1 on warn only with ``--strict``.
"""

import hashlib
import json
import os
import time
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

import httpx
import typer

from packsentinel_cli.report import render_json, render_markdown, render_text
from packsentinel_core import __version__, attestation
from packsentinel_core.lockfile import DEFAULT_REGISTRY_HOSTS, LockfileError, parse_any_lockfile
from packsentinel_core.packages import InvalidPackageRef, PackageRef
from packsentinel_core.policy import Policy

POLL_INTERVAL_SECONDS = 2.0
# Read from the environment only, never a flag: flags end up in shell history and CI logs.
API_KEY_ENV = "PACKSENTINEL_API_KEY"


def _client(timeout: float) -> httpx.Client:
    key = os.environ.get(API_KEY_ENV, "").strip()
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return httpx.Client(timeout=timeout, headers=headers)


class ExitCode(IntEnum):
    PASS = 0
    WARN = 1
    BLOCK = 2
    ERROR = 3


app = typer.Typer(
    help="Catch malicious npm packages before they are installed.",
    no_args_is_help=True,
)

ApiUrl = Annotated[
    str,
    typer.Option("--api-url", envvar="PACKSENTINEL_API_URL", help="PackSentinel API base URL."),
]


@app.command()
def version() -> None:
    """Print the CLI version."""
    typer.echo(f"packsentinel {__version__}")


@app.command()
def health(api_url: ApiUrl = "http://localhost:8000") -> None:
    """Check that the PackSentinel API is reachable."""
    url = api_url.rstrip("/") + "/healthz"
    try:
        response = httpx.get(url, timeout=5.0)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        typer.secho(f"API unreachable at {url}: {exc.__class__.__name__}", fg="red", err=True)
        raise typer.Exit(ExitCode.ERROR) from exc
    typer.secho(f"API ok ({response.json().get('version', '?')}) at {api_url}", fg="green")


def _package_url(api_url: str, ref: PackageRef) -> str:
    name = quote(ref.name, safe="")  # @scope/name -> %40scope%2Fname
    return f"{api_url.rstrip('/')}/api/v1/packages/{ref.ecosystem.value}/{name}/{ref.version}"


def _print_version(data: dict[str, Any]) -> None:
    fields = [
        ("status", data.get("ingest_status")),
        ("error", data.get("ingest_error")),
        ("integrity", data.get("integrity")),
        ("size", f"{data['size_bytes']:,} bytes" if data.get("size_bytes") else None),
        ("files", data.get("file_count")),
        ("install script", data.get("has_install_script")),
        ("provenance", data.get("has_provenance")),
        ("previous version", data.get("previous_version")),
        ("artifact", data.get("artifact_key")),
    ]
    for label, value in fields:
        if value is not None:
            typer.echo(f"  {label:<17}{value}")


VERDICT_EXIT = {"allow": ExitCode.PASS, "warn": ExitCode.WARN, "block": ExitCode.BLOCK}
VERDICT_COLOUR = {"allow": "green", "warn": "yellow", "block": "red"}


def _finished(data: dict[str, Any]) -> bool:
    analysis = data.get("analysis")
    if analysis and analysis["status"] in {"done", "error"}:
        return True
    # Ingest failed before anything was stored: no analysis will follow. (A refused archive
    # is stored, and its analysis reports it as a finding, so keep waiting for that.)
    return data["ingest_status"] == "error" and not data.get("artifact_key")


def _print_analysis(analysis: dict[str, Any]) -> None:
    verdict = analysis.get("verdict") or "error"
    typer.secho(
        f"  {'verdict':<17}{verdict.upper()} (score {analysis.get('score')}/100)",
        fg=VERDICT_COLOUR.get(verdict, "red"),
        bold=True,
    )
    if analysis.get("baseline_version"):
        typer.echo(f"  {'compared with':<17}{analysis['baseline_version']}")
    findings = analysis.get("findings") or []
    if not findings:
        typer.echo("  no findings")
    for f in findings:
        if f["weight"] < 0:  # a dampener: show it, but as context rather than a warning
            typer.secho(f"  [{'trust':<8}] {f['rule_id']:<32} {f['message']}", fg="green")
            continue
        where = f["file_path"] or ""
        if where and f.get("line"):
            where += f":{f['line']}"
        typer.echo(f"  [{f['severity']:<8}] {f['rule_id']:<32} {where}")
        typer.echo(f"             {f['message']}")
        if f.get("evidence"):
            typer.echo(f"             > {f['evidence']}")


@app.command()
def analyze(
    package: Annotated[str, typer.Argument(help="Package reference, e.g. npm:left-pad@1.3.0")],
    api_url: ApiUrl = "http://localhost:8000",
    wait: Annotated[bool, typer.Option(help="Wait for the result.")] = True,
    timeout: Annotated[float, typer.Option(help="Seconds to wait.")] = 120.0,
) -> None:
    """Analyze one package version. Exit code: 0 allow, 1 warn, 2 block, 3 error."""
    try:
        ref = PackageRef.parse(package)
    except InvalidPackageRef as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(ExitCode.ERROR) from exc

    url = _package_url(api_url, ref)
    try:
        with _client(10.0) as client:
            response = client.post(f"{url}/analyze")
            response.raise_for_status()
            data: dict[str, Any] = response.json()
            deadline = time.monotonic() + timeout
            while wait and not _finished(data) and time.monotonic() < deadline:
                time.sleep(POLL_INTERVAL_SECONDS)
                response = client.get(url)
                response.raise_for_status()
                data = response.json()
    except httpx.HTTPError as exc:
        typer.secho(f"API request failed: {exc}", fg="red", err=True)
        raise typer.Exit(ExitCode.ERROR) from exc

    typer.secho(str(ref), bold=True)
    _print_version(data)
    analysis = data.get("analysis")
    if analysis:
        _print_analysis(analysis)
    if not wait:
        return
    if not _finished(data):
        typer.secho(
            f"Timed out after {timeout:.0f}s; analysis not finished.", fg="yellow", err=True
        )
        raise typer.Exit(ExitCode.ERROR)
    verdict = analysis.get("verdict") if analysis else None
    raise typer.Exit(VERDICT_EXIT.get(verdict or "", ExitCode.ERROR))


class Format(StrEnum):
    TEXT = "text"
    JSON = "json"
    MARKDOWN = "markdown"


def _fail(message: str) -> typer.Exit:
    typer.secho(message, fg="red", err=True)
    return typer.Exit(ExitCode.ERROR)


def _load_policy(path: Path | None) -> Policy:
    if path is None:
        return Policy()
    try:
        return Policy.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _fail(f"invalid policy file {path}: {exc}") from exc


def scan_exit_code(verdict: str, *, strict: bool) -> ExitCode:
    if verdict == "block":
        return ExitCode.BLOCK
    if verdict == "warn":
        return ExitCode.WARN if strict else ExitCode.PASS
    if verdict == "allow":
        return ExitCode.PASS
    return ExitCode.ERROR  # error, or pending after the final read


@app.command()
def scan(
    lockfile: Annotated[
        Path,
        typer.Argument(help="Path to package-lock.json or pnpm-lock.yaml.", dir_okay=False),
    ] = Path("package-lock.json"),
    api_url: ApiUrl = "http://localhost:8000",
    policy_file: Annotated[
        Path | None, typer.Option("--policy", help="Policy JSON file.", dir_okay=False)
    ] = None,
    prod_only: Annotated[bool, typer.Option(help="Skip devDependencies.")] = False,
    registry_host: Annotated[
        list[str] | None,
        typer.Option(help="Extra registry host whose tarballs count as registry packages."),
    ] = None,
    output_format: Annotated[Format, typer.Option("--format")] = Format.TEXT,
    strict: Annotated[bool, typer.Option(help="Exit 1 when the verdict is warn.")] = False,
    timeout: Annotated[float, typer.Option(help="Seconds to wait for analyses.")] = 300.0,
    web_url: Annotated[
        str, typer.Option(envvar="PACKSENTINEL_WEB_URL", help="Dashboard URL for report links.")
    ] = "",
    comment_file: Annotated[
        Path | None,
        typer.Option(help="Also write the Markdown pull request comment to this file."),
    ] = None,
    attestation_file: Annotated[
        Path | None,
        typer.Option("--attestation", help="Also save the signed verdict (DSSE) to this file."),
    ] = None,
    source: Annotated[str, typer.Option(hidden=True)] = "cli",
) -> None:
    """Check every package a lockfile installs. Exit 0 pass, 1 warn (--strict), 2 block, 3 error."""
    policy = _load_policy(policy_file)
    try:
        text = lockfile.read_text(encoding="utf-8")
        hosts = DEFAULT_REGISTRY_HOSTS | {h.lower() for h in registry_host or []}
        lock = parse_any_lockfile(lockfile.name, text, hosts)
    except (OSError, LockfileError) as exc:
        raise _fail(f"cannot read {lockfile}: {exc}") from exc
    if prod_only:
        lock = lock.production()

    body = {
        "source": source,
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "commit_sha": os.environ.get("GITHUB_SHA"),
        "policy": policy.model_dump(mode="json"),
        "packages": [
            {
                "name": p.ref.name,
                "version": p.ref.version,
                "integrity": p.integrity,
                "dev": p.dev,
                "introduced_by": list(p.introduced_by),
                "path": list(p.path),
            }
            for p in lock.packages
        ],
        "unverifiable": [
            {"name": u.name, "spec": u.spec, "reason": u.reason} for u in lock.unverifiable
        ],
    }
    base = api_url.rstrip("/") + "/api/v1/scans"
    typer.echo(f"Checking {len(lock.packages)} packages from {lockfile}...", err=True)
    try:
        with _client(30.0) as client:
            response = client.post(base, json=body)
            response.raise_for_status()
            result: dict[str, Any] = response.json()
            url = f"{base}/{result['id']}"
            deadline = time.monotonic() + timeout
            while result["counts"].get("pending") and time.monotonic() < deadline:
                time.sleep(POLL_INTERVAL_SECONDS)
                result = client.get(url).raise_for_status().json()
            if result["counts"].get("pending"):
                typer.secho(f"Timed out after {timeout:.0f}s.", fg="yellow", err=True)
                result = client.get(url, params={"final": "true"}).raise_for_status().json()
            if attestation_file is not None:
                _save_attestation(client, f"{url}/attestation", attestation_file)
    except httpx.HTTPStatusError as exc:
        detail = exc.response.text[:500]
        raise _fail(f"API rejected the scan ({exc.response.status_code}): {detail}") from exc
    except httpx.HTTPError as exc:
        raise _fail(f"API request failed: {exc}") from exc

    if comment_file is not None:
        try:
            comment_file.write_text(render_markdown(result, web_url), encoding="utf-8")
        except OSError as exc:
            raise _fail(f"cannot write {comment_file}: {exc}") from exc
    if output_format is Format.JSON:
        typer.echo(render_json(result))
    elif output_format is Format.MARKDOWN:
        typer.echo(render_markdown(result, web_url), nl=False)
    else:
        for line, colour in render_text(result):
            typer.secho(line, fg=colour, bold=line is not None and not line.startswith(" "))
    raise typer.Exit(scan_exit_code(result["verdict"], strict=strict))


def _save_attestation(client: httpx.Client, url: str, path: Path) -> None:
    # Best effort: a deployment without a signing key, or a scan still pending after the
    # timeout, has no attestation. The verdict still stands.
    response = client.get(url)
    if response.status_code != 200:
        typer.secho(f"No attestation saved ({response.status_code}).", fg="yellow", err=True)
        return
    try:
        path.write_text(json.dumps(response.json(), indent=1) + "\n", encoding="utf-8")
    except OSError as exc:
        raise _fail(f"cannot write {path}: {exc}") from exc


def _sha512(path: Path) -> str:
    digest = hashlib.sha512()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


@app.command()
def verify(
    envelope_file: Annotated[
        Path, typer.Argument(help="Signed verdict (DSSE JSON) from scan --attestation.")
    ],
    key_file: Annotated[
        Path, typer.Option("--key", help="PEM public key from /api/v1/attestation/key.")
    ],
    artifact: Annotated[
        list[Path] | None,
        typer.Option(help="Tarball that must be named in the verdict. Repeatable."),
    ] = None,
) -> None:
    """Check a signed verdict offline. Exit 0 passed, 2 failed, 3 bad signature or artifact."""
    try:
        envelope = json.loads(envelope_file.read_text(encoding="utf-8"))
        public = attestation.load_public_pem(key_file.read_bytes())
        stmt = attestation.verify(envelope, public).statement
    except (OSError, ValueError, attestation.VerificationError) as exc:
        raise _fail(f"NOT VERIFIED: {exc}") from exc
    predicate = stmt["predicate"]
    by_digest = {s["digest"].get("sha512"): s for s in stmt["subject"]}
    typer.secho(f"Signature OK (key {attestation.key_id(public)[:16]})", fg="green")
    typer.echo(f"  {'resource':<10}{predicate['resourceUri']}")
    typer.echo(f"  {'verified':<10}{predicate['timeVerified']}")
    typer.echo(f"  {'packages':<10}{len(stmt['subject'])}")
    for path in artifact or []:
        try:
            subject = by_digest.get(_sha512(path))
        except OSError as exc:
            raise _fail(f"cannot read {path}: {exc}") from exc
        if subject is None:
            raise _fail(f"NOT VERIFIED: {path} is not covered by this verdict")
        verdict = subject.get("annotations", {}).get("verdict", "?")
        typer.echo(f"  {path.name}: {subject['name']} {verdict}")
    passed = predicate["verificationResult"] == "PASSED"
    typer.secho(f"Result: {predicate['verificationResult']}", fg="green" if passed else "red")
    raise typer.Exit(ExitCode.PASS if passed else ExitCode.BLOCK)


if __name__ == "__main__":
    app()
