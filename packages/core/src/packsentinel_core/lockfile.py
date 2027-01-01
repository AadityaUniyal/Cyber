"""Read npm ``package-lock.json`` (lockfileVersion 1, 2 and 3) and pnpm ``pnpm-lock.yaml``
(lockfileVersion 9.0, pnpm 9 and later).

The lockfile says exactly which versions an install will use, so it is what a CI gate
must check (docs/06-workflows.md, W1). Parsing happens on the CI runner; only names,
versions and integrity hashes are sent to the API. The ``resolved`` URLs in a lockfile
are never fetched: the API always downloads from its own allow-listed registry (threat
model T6). A lockfile entry that resolves somewhere else is reported, not trusted.
"""

import json
import re
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

import yaml

from packsentinel_core.domain import Ecosystem
from packsentinel_core.packages import InvalidPackageRef, PackageRef

DEFAULT_REGISTRY_HOSTS = frozenset({"registry.npmjs.org"})
MAX_LOCKFILE_BYTES = 50 * 1024 * 1024


class LockfileError(ValueError):
    """The file is not a lockfile this parser understands."""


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


# ----------------------------------------------------------------------------- pnpm
PNPM_VERSIONS = ("9.0",)
_PEERS = re.compile(r"\(.*\)$")  # "19.0.0(react@19.0.0)": the peer suffix pnpm adds


def _pnpm_split(key: str) -> tuple[str, str]:
    """ "@s/a@1.0.0(peer@2.0.0)" -> ("@s/a", "1.0.0")."""
    base = _PEERS.sub("", key.split("(", 1)[0] if "(" in key else key)
    at = base.rfind("@")
    if at <= 0:
        raise LockfileError(f"unexpected pnpm package key {key!r}")
    return base[:at], base[at + 1 :]


def _pnpm_target(name: str, value: Any) -> str | None:
    """The snapshot key a dependency points at; None for workspace links and local paths."""
    if not isinstance(value, str) or value.startswith(("link:", "file:")):
        return None
    if "@" in value.split("(", 1)[0].lstrip("@"):  # an alias: "string-width@4.2.3"
        return value
    return f"{name}@{value}"


def _pnpm_deps(entry: Any, fields: Iterable[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if not isinstance(entry, dict):
        return out
    for f in fields:
        deps = entry.get(f)
        if not isinstance(deps, dict):
            continue
        for name, value in deps.items():
            # importers: {specifier, version}; snapshots: the version string itself
            raw = value.get("version") if isinstance(value, dict) else value
            target = _pnpm_target(str(name), raw)
            if target is not None:
                out.append((str(name), target))
    return out


def _pnpm_classify(
    key: str, meta: dict[str, Any], hosts: frozenset[str]
) -> LockedPackage | Unverifiable:
    name, version = _pnpm_split(key)
    raw = meta.get("resolution")
    resolution: dict[str, Any] = raw if isinstance(raw, dict) else {}
    tarball = resolution.get("tarball")
    if resolution.get("type") in {"git", "directory"} or resolution.get("repo"):
        return Unverifiable(name, str(resolution.get("repo") or version)[:200],
                            "not installed from a registry")  # fmt: skip
    if isinstance(tarball, str):
        parts = urlsplit(tarball)
        if parts.scheme not in {"https", "http"} or (parts.hostname or "").lower() not in hosts:
            return Unverifiable(name, tarball[:200], f"resolved from {parts.hostname or tarball}")
    try:
        ref = PackageRef(Ecosystem.NPM, name, version)
    except InvalidPackageRef as exc:
        return Unverifiable(name, version, str(exc))
    integrity = resolution.get("integrity")
    return LockedPackage(ref, integrity if isinstance(integrity, str) else None, dev=False)


def parse_pnpm_lockfile(
    text: str, registry_hosts: Iterable[str] = DEFAULT_REGISTRY_HOSTS
) -> Lockfile:
    """pnpm lockfile v9. Packages without a tarball URL come from the registry pnpm was
    configured with, which the lockfile does not record; they are checked against the
    API's own allow-listed registry like every other package (threat model T6)."""
    if len(text) > MAX_LOCKFILE_BYTES:
        raise LockfileError("lockfile is larger than 50 MB")
    try:
        data = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))  # noqa: S506 - safe loader
    except yaml.YAMLError as exc:
        raise LockfileError(f"not valid YAML: {exc}") from exc
    if not isinstance(data, dict) or "lockfileVersion" not in data:
        raise LockfileError("not a pnpm-lock.yaml (no lockfileVersion)")
    if str(data["lockfileVersion"]) not in PNPM_VERSIONS:
        raise LockfileError(f"unsupported pnpm lockfileVersion {data['lockfileVersion']!r}")
    hosts = frozenset(h.lower() for h in registry_hosts)
    packages = data.get("packages") or {}
    snapshots = data.get("snapshots") or {}
    importers = data.get("importers") or {}
    if not all(isinstance(x, dict) for x in (packages, snapshots, importers)):
        raise LockfileError("malformed pnpm-lock.yaml")

    prod_fields = ("dependencies", "optionalDependencies")
    direct = [d for imp in importers.values() for d in _pnpm_deps(imp, prod_fields)]
    direct_dev = [d for imp in importers.values() for d in _pnpm_deps(imp, ("devDependencies",))]

    def children(key: str) -> list[tuple[str, str]]:
        return _pnpm_deps(snapshots.get(key), prod_fields)

    reached_by: dict[str, set[str]] = {}
    shortest: dict[str, tuple[str, ...]] = {}
    prod: set[str] = set()
    for i, (dep, start) in enumerate([*direct, *direct_dev]):
        is_prod = i < len(direct)
        queue: deque[tuple[str, tuple[str, ...]]] = deque([(start, (dep,))])
        seen = {start}
        while queue:  # breadth-first: the first chain found is a shortest one
            key, chain = queue.popleft()
            reached_by.setdefault(key, set()).add(dep)
            if is_prod:
                prod.add(key)
            if key not in shortest or len(chain) < len(shortest[key]):
                shortest[key] = chain
            for child_name, child in children(key):
                if child not in seen:
                    seen.add(child)
                    queue.append((child, (*chain, _pnpm_split(child)[0] or child_name)))

    found: dict[tuple[str, str], LockedPackage] = {}
    result = Lockfile()
    seen_unverifiable: set[tuple[str, str]] = set()
    for key in snapshots or packages:
        name, version = _pnpm_split(str(key))
        meta = packages.get(f"{name}@{version}")
        item = _pnpm_classify(str(key), meta if isinstance(meta, dict) else {}, hosts)
        if isinstance(item, Unverifiable):
            if (item.name, item.spec) not in seen_unverifiable:
                seen_unverifiable.add((item.name, item.spec))
                result.unverifiable.append(item)
            continue
        roots = reached_by.get(str(key), set())
        chain = shortest.get(str(key), ())
        item = replace(item, dev=str(key) not in prod)
        previous = found.get((name, version))
        if previous is not None:  # the same version under different peer dependencies
            roots = roots | set(previous.introduced_by)
            if previous.path and (not chain or len(previous.path) <= len(chain)):
                chain = previous.path
            item = replace(item, dev=previous.dev and item.dev)
        found[(name, version)] = replace(item, introduced_by=tuple(sorted(roots)), path=chain)
    result.packages = sorted(found.values(), key=lambda p: (p.ref.name, p.ref.version))
    return result


def parse_any_lockfile(
    filename: str, text: str, registry_hosts: Iterable[str] = DEFAULT_REGISTRY_HOSTS
) -> Lockfile:
    """Pick the parser by file name: pnpm-lock.yaml, otherwise package-lock.json."""
    if filename.endswith((".yaml", ".yml")):
        return parse_pnpm_lockfile(text, registry_hosts)
    return parse_lockfile(text, registry_hosts)
