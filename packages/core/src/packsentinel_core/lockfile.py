"""Read npm ``package-lock.json`` files (lockfileVersion 1, 2 and 3).

The lockfile says exactly which versions an install will use, so it is what a CI gate
must check (docs/06-workflows.md, W1). Parsing happens on the CI runner; only names,
versions and integrity hashes are sent to the API. The ``resolved`` URLs in a lockfile
are never fetched: the API always downloads from its own allow-listed registry (threat
model T6). A lockfile entry that resolves somewhere else is reported, not trusted.
"""

import json
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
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
    # Blast radius: the direct dependencies whose install pulls this package in, and the
    # shortest chain from one of them to it (direct dependency first, this package last).
    # Empty when the lockfile has no dependency graph (lockfileVersion 1).
    introduced_by: tuple[str, ...] = ()
    path: tuple[str, ...] = ()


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


DEPENDENCY_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")


def _v2_entries(data: dict[str, Any]) -> Iterator[tuple[str | None, str, dict[str, Any]]]:
    for path, entry in data.get("packages", {}).items():
        if path and isinstance(entry, dict) and "node_modules/" in path:
            yield path, _name_from_path(path), entry


def _v1_entries(deps: dict[str, Any]) -> Iterator[tuple[str | None, str, dict[str, Any]]]:
    for name, entry in deps.items():
        if isinstance(entry, dict):
            yield None, name, entry
            yield from _v1_entries(entry.get("dependencies") or {})


def _parent(path: str) -> str:
    # "node_modules/a/node_modules/b" -> "node_modules/a"; "node_modules/a" -> "" (the root)
    head, sep, _ = path.rpartition("/node_modules/")
    return head if sep else ""


def _resolve(packages: dict[str, Any], from_path: str, name: str) -> str | None:
    """Node's lookup: the nearest node_modules/<name> from from_path up to the root."""
    here: str | None = from_path
    while here is not None:
        candidate = f"{here}/node_modules/{name}" if here else f"node_modules/{name}"
        if isinstance(packages.get(candidate), dict):
            return candidate
        here = _parent(here) if here else None
    return None


def _dependency_names(entry: dict[str, Any], fields: Iterable[str]) -> list[str]:
    names: list[str] = []
    for f in fields:
        deps = entry.get(f)
        if isinstance(deps, dict):
            names += [n for n in deps if isinstance(n, str) and n not in names]
    return names


def _blast_radius(
    packages: dict[str, Any],
) -> dict[str, tuple[frozenset[str], tuple[str, ...]]]:
    """For each installed path: the direct dependencies that reach it, and its shortest chain."""
    root = packages.get("")
    if not isinstance(root, dict):
        return {}
    # Production dependencies first, so that on a tie the shortest chain shown is one that ships.
    direct = _dependency_names(root, (*DEPENDENCY_FIELDS, "devDependencies"))
    edges: dict[str, list[str]] = {}

    def children(path: str) -> list[str]:
        if path not in edges:
            entry = packages[path]
            found = (
                _resolve(packages, path, n) for n in _dependency_names(entry, DEPENDENCY_FIELDS)
            )
            edges[path] = [c for c in found if c is not None]
        return edges[path]

    reached_by: dict[str, set[str]] = {}
    shortest: dict[str, tuple[str, ...]] = {}
    for dep in direct:
        start = _resolve(packages, "", dep)
        if start is None:
            continue
        queue: deque[tuple[str, tuple[str, ...]]] = deque([(start, (dep,))])
        seen = {start}
        while queue:  # breadth-first, so the first chain found to a path is a shortest one
            path, chain = queue.popleft()
            reached_by.setdefault(path, set()).add(dep)
            if path not in shortest or len(chain) < len(shortest[path]):
                shortest[path] = chain
            for child in children(path):
                if child not in seen:
                    seen.add(child)
                    queue.append((child, (*chain, _name_from_path(child))))
    return {p: (frozenset(reached_by[p]), shortest[p]) for p in reached_by}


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
    radius: dict[str, tuple[frozenset[str], tuple[str, ...]]] = {}
    if version in (2, 3) and isinstance(data.get("packages"), dict):
        entries = _v2_entries(data)
        radius = _blast_radius(data["packages"])
    elif version == 1 and isinstance(data.get("dependencies"), dict):
        entries = _v1_entries(data["dependencies"])
    else:
        raise LockfileError(f"unsupported lockfileVersion {version!r}")

    found: dict[tuple[str, str], LockedPackage] = {}
    result = Lockfile()
    seen_unverifiable: set[tuple[str, str]] = set()
    for path, name, entry in entries:
        item = _classify(name, entry, hosts)
        if isinstance(item, Unverifiable):
            if (item.name, item.spec) not in seen_unverifiable:
                seen_unverifiable.add((item.name, item.spec))
                result.unverifiable.append(item)
        elif item is not None:
            roots, chain = radius.get(path or "", (frozenset(), ()))
            key = (item.ref.name, item.ref.version)
            previous = found.get(key)
            if previous is not None:  # another installed copy of the same version
                roots |= set(previous.introduced_by)
                if previous.path and (not chain or len(previous.path) <= len(chain)):
                    chain = previous.path
                # A package is dev-only if every copy of it is dev-only.
                item = replace(item, dev=previous.dev and item.dev)
            found[key] = replace(item, introduced_by=tuple(sorted(roots)), path=chain)
    result.packages = sorted(found.values(), key=lambda p: (p.ref.name, p.ref.version))
    return result
