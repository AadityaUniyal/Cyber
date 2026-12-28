"""Read npm ``package-lock.json`` files (lockfileVersion 1, 2 and 3).

The lockfile says exactly which versions an install will use, so it is what a CI gate
must check (docs/06-workflows.md, W1). Parsing happens on the CI runner; only names,
versions and integrity hashes are sent to the API. The ``resolved`` URLs in a lockfile
are never fetched: the API always downloads from its own allow-listed registry (threat
model T6). A lockfile entry that resolves somewhere else is reported, not trusted.
"""

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from packsentinel_core.domain import Ecosystem
from packsentinel_core.packages import InvalidPackageRef, PackageRef

DEFAULT_REGISTRY_HOSTS = frozenset({"registry.npmjs.org"})
MAX_LOCKFILE_BYTES = 50 * 1024 * 1024


class LockfileError(ValueError):
    """The file is not a package-lock.json this parser understands."""


@dataclass(frozen=True)
class LockedPackage:
    ref: PackageRef
    integrity: str | None
    dev: bool  # only needed for development (devDependencies and their dependencies)


@dataclass(frozen=True)
class Unverifiable:
    """An entry PackSentinel cannot analyze: git/file/tarball dependencies, other hosts."""

    name: str
    spec: str  # what the lockfile points at
    reason: str


@dataclass
class Lockfile:
    packages: list[LockedPackage] = field(default_factory=list)
    unverifiable: list[Unverifiable] = field(default_factory=list)

    def production(self) -> "Lockfile":
        return Lockfile([p for p in self.packages if not p.dev], self.unverifiable)


def _name_from_path(path: str) -> str:
    # "node_modules/a/node_modules/@s/b" -> "@s/b"
    return path.rsplit("node_modules/", 1)[-1]


def _classify(
    name: str, entry: dict[str, Any], registry_hosts: frozenset[str]
) -> LockedPackage | Unverifiable | None:
    if entry.get("link") or entry.get("inBundle") or entry.get("bundled"):
        return None  # workspace links and bundled copies are not installed from a registry
    version = entry.get("version")
    if not isinstance(version, str):
        return None
    alias_target = entry.get("name")
    real_name: str = alias_target if isinstance(alias_target, str) else name  # aliases
    resolved = entry.get("resolved")
    if version.startswith(("git", "file:", "http:", "https:", "github:")):
        return Unverifiable(real_name, version, "not installed from a registry")
    if isinstance(resolved, str):
        parts = urlsplit(resolved)
        if parts.scheme not in {"https", "http"}:
            return Unverifiable(real_name, resolved[:200], "not installed from a registry")
        if (parts.hostname or "").lower() not in registry_hosts:
            return Unverifiable(real_name, resolved[:200], f"resolved from {parts.hostname}")
    try:
        ref = PackageRef(Ecosystem.NPM, real_name, version)
    except InvalidPackageRef as exc:
        return Unverifiable(real_name, version, str(exc))
    raw_integrity = entry.get("integrity")
    integrity = raw_integrity if isinstance(raw_integrity, str) else None
    return LockedPackage(ref, integrity, bool(entry.get("dev")))


def _v2_entries(data: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for path, entry in data.get("packages", {}).items():
        if path and isinstance(entry, dict) and "node_modules/" in path:
            yield _name_from_path(path), entry


def _v1_entries(deps: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for name, entry in deps.items():
        if isinstance(entry, dict):
            yield name, entry
            yield from _v1_entries(entry.get("dependencies") or {})


def parse_lockfile(text: str, registry_hosts: Iterable[str] = DEFAULT_REGISTRY_HOSTS) -> Lockfile:
    if len(text) > MAX_LOCKFILE_BYTES:
        raise LockfileError("lockfile is larger than 50 MB")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise LockfileError(f"not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or "lockfileVersion" not in data:
        raise LockfileError("not a package-lock.json (no lockfileVersion)")
    hosts = frozenset(h.lower() for h in registry_hosts)
    version = data["lockfileVersion"]
    if version in (2, 3) and isinstance(data.get("packages"), dict):
        entries = _v2_entries(data)
    elif version == 1 and isinstance(data.get("dependencies"), dict):
        entries = _v1_entries(data["dependencies"])
    else:
        raise LockfileError(f"unsupported lockfileVersion {version!r}")

    found: dict[tuple[str, str], LockedPackage] = {}
    result = Lockfile()
    seen_unverifiable: set[tuple[str, str]] = set()
    for name, entry in entries:
        item = _classify(name, entry, hosts)
        if isinstance(item, Unverifiable):
            if (item.name, item.spec) not in seen_unverifiable:
                seen_unverifiable.add((item.name, item.spec))
                result.unverifiable.append(item)
        elif item is not None:
            key = (item.ref.name, item.ref.version)
            previous = found.get(key)
            # A package is dev-only if every copy of it is dev-only.
            if previous is None or (previous.dev and not item.dev):
                found[key] = item
    result.packages = sorted(found.values(), key=lambda p: (p.ref.name, p.ref.version))
    return result
