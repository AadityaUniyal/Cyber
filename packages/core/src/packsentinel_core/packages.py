"""Validated references to a package version, e.g. ``npm:left-pad@1.3.0``.

Every name and version that reaches the fetcher passes through here first, so a
user-supplied string can never smuggle a path, URL or query into a registry request
(docs/10-threat-model.md, T6).
"""

import re
from dataclasses import dataclass
from functools import total_ordering
from urllib.parse import quote

from packsentinel_core.domain import Ecosystem

# npm name rules: at most 214 chars, URL-safe characters, no leading "." or "_".
# Uppercase is rejected for new packages, but legacy packages such as "JSONStream" exist,
# so it is allowed here.
_NPM_PART = r"[A-Za-z0-9][A-Za-z0-9._~-]*"
_NPM_NAME_RE = re.compile(rf"^(?:@{_NPM_PART}/)?{_NPM_PART}$", re.ASCII)
_NPM_NAME_MAX = 214

_SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$",
    re.ASCII,
)
_VERSION_MAX = 256


class InvalidPackageRef(ValueError):
    """The string is not a valid package reference."""


def validate_npm_name(name: str) -> str:
    if len(name) > _NPM_NAME_MAX or not _NPM_NAME_RE.fullmatch(name):
        raise InvalidPackageRef(f"invalid npm package name: {name[:80]!r}")
    return name


def validate_version(version: str) -> str:
    if len(version) > _VERSION_MAX or not _SEMVER_RE.fullmatch(version):
        raise InvalidPackageRef(f"invalid semver version: {version[:80]!r}")
    return version


@total_ordering
@dataclass(frozen=True)
class SemVer:
    """Just enough semver ordering to find the previous release of a package."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()

    @classmethod
    def parse(cls, version: str) -> "SemVer":
        match = _SEMVER_RE.fullmatch(version)
        if match is None:
            raise InvalidPackageRef(f"invalid semver version: {version[:80]!r}")
        pre = tuple(match["pre"].split(".")) if match["pre"] else ()
        return cls(int(match["major"]), int(match["minor"]), int(match["patch"]), pre)

    def _key(self) -> tuple[int, int, int, int, tuple[tuple[int, int, str], ...]]:
        # A release sorts after its pre-releases; numeric identifiers sort before text ones.
        pre_key = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in self.prerelease)
        return (self.major, self.minor, self.patch, 0 if self.prerelease else 1, pre_key)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._key() < other._key()


@dataclass(frozen=True)
class PackageRef:
    ecosystem: Ecosystem
    name: str
    version: str

    def __post_init__(self) -> None:
        validate_npm_name(self.name)
        validate_version(self.version)

    @classmethod
    def parse(cls, text: str) -> "PackageRef":
        """Parse ``npm:name@version`` or ``npm:@scope/name@version``."""
        ecosystem_text, sep, rest = text.strip().partition(":")
        if not sep:
            raise InvalidPackageRef("expected '<ecosystem>:<name>@<version>'")
        try:
            ecosystem = Ecosystem(ecosystem_text.lower())
        except ValueError as exc:
            raise InvalidPackageRef(f"unsupported ecosystem: {ecosystem_text[:20]!r}") from exc
        at = rest.rfind("@")
        if at <= 0:  # 0 would be the leading "@" of a scope, not a version separator
            raise InvalidPackageRef("missing '@<version>'")
        return cls(ecosystem, rest[:at], rest[at + 1 :])

    @property
    def registry_path(self) -> str:
        """URL path segment for the registry: ``@scope/name`` becomes ``@scope%2Fname``."""
        return quote(self.name, safe="@")

    def __str__(self) -> str:
        return f"{self.ecosystem.value}:{self.name}@{self.version}"
