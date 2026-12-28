"""Labelled samples: one release to score, its label, and the release before it."""

import gzip
import io
import tarfile
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

from packsentinel_rules import VersionFacts


class Label(StrEnum):
    MALICIOUS = "malicious"
    BENIGN = "benign"


@dataclass(frozen=True)
class Release:
    facts: VersionFacts
    tarball: bytes
    has_install_script: bool


@dataclass(frozen=True)
class Sample:
    id: str  # e.g. "npm:semver@7.7.3" or "synthetic:install-env-exfil"
    label: Label
    source: str  # "popular", "synthetic" or "external"
    group: str  # campaign or package: resampled as a unit, so near-duplicates do not count twice
    release: Release
    previous: Release | None = None
    pattern: str = ""  # attack pattern, malicious samples only


def unpacked_size(tarball: bytes) -> int | None:
    """Sum of regular file sizes, as ingest records it; None if the archive is unreadable."""
    try:
        with (
            gzip.GzipFile(fileobj=io.BytesIO(tarball)) as gz,
            tarfile.open(fileobj=gz, mode="r|") as tar,
        ):
            return sum(m.size for m in tar if m.isfile())
    except (OSError, tarfile.TarError, EOFError):
        return None


def _time(value: Any) -> datetime | None:
    if value is None or isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def facts_to_json(facts: VersionFacts) -> dict[str, Any]:
    return {
        "name": facts.name,
        "version": facts.version,
        "published_at": facts.published_at.isoformat() if facts.published_at else None,
        "package_created_at": (
            facts.package_created_at.isoformat() if facts.package_created_at else None
        ),
        "maintainers": list(facts.maintainers),
        "has_provenance": facts.has_provenance,
    }


def facts_from_json(data: dict[str, Any], tarball: bytes | None = None) -> VersionFacts:
    return VersionFacts(
        name=str(data["name"]),
        version=str(data["version"]),
        published_at=_time(data.get("published_at")),
        package_created_at=_time(data.get("package_created_at")),
        maintainers=tuple(str(m) for m in data.get("maintainers") or ()),
        has_provenance=data.get("has_provenance"),
        unpacked_bytes=unpacked_size(tarball) if tarball is not None else None,
    )
