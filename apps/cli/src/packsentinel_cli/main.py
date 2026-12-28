"""``packsentinel`` CLI. Exit codes follow docs/09-api-design.md:

0 pass, 1 warn, 2 block, 3 error.
"""

from enum import IntEnum
from typing import Annotated

import httpx
import typer

from packsentinel_core import __version__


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


if __name__ == "__main__":
    app()
