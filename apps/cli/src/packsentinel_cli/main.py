"""``packsentinel`` CLI. Exit codes follow docs/09-api-design.md:

0 pass, 1 warn, 2 block, 3 error.
"""

import time
from enum import IntEnum
from typing import Annotated, Any
from urllib.parse import quote

import httpx
import typer

from packsentinel_core import __version__
from packsentinel_core.packages import InvalidPackageRef, PackageRef

POLL_INTERVAL_SECONDS = 2.0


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


@app.command()
def analyze(
    package: Annotated[str, typer.Argument(help="Package reference, e.g. npm:left-pad@1.3.0")],
    api_url: ApiUrl = "http://localhost:8000",
    wait: Annotated[bool, typer.Option(help="Wait for the result.")] = True,
    timeout: Annotated[float, typer.Option(help="Seconds to wait.")] = 120.0,
) -> None:
    """Request analysis of one package version."""
    try:
        ref = PackageRef.parse(package)
    except InvalidPackageRef as exc:
        typer.secho(str(exc), fg="red", err=True)
        raise typer.Exit(ExitCode.ERROR) from exc

    url = _package_url(api_url, ref)
    try:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(f"{url}/analyze")
            response.raise_for_status()
            data: dict[str, Any] = response.json()
            deadline = time.monotonic() + timeout
            while wait and data["ingest_status"] == "pending" and time.monotonic() < deadline:
                time.sleep(POLL_INTERVAL_SECONDS)
                response = client.get(url)
                response.raise_for_status()
                data = response.json()
    except httpx.HTTPError as exc:
        typer.secho(f"API request failed: {exc}", fg="red", err=True)
        raise typer.Exit(ExitCode.ERROR) from exc

    status = data["ingest_status"]
    colour = {"fetched": "green", "error": "red"}.get(status, "yellow")
    typer.secho(str(ref), bold=True)
    _print_version(data)
    if status == "pending" and wait:
        typer.secho(f"Timed out after {timeout:.0f}s; still pending.", fg=colour, err=True)
    if status in {"error", "pending"} and wait:
        raise typer.Exit(ExitCode.ERROR)


if __name__ == "__main__":
    app()
