"""Popular benign set: the most downloaded npm packages, latest release and the one before.

``freeze`` resolves names to exact versions and integrity hashes once and writes a manifest
that is committed, so every later run scores the same bytes. ``fetch`` downloads the
tarballs into a cache outside the repository and checks every hash. ``load`` reads only
the cache, so scoring is offline and repeatable.
"""

import hashlib
import json
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packsentinel_core.domain import Ecosystem
from packsentinel_core.packages import PackageRef
from packsentinel_eval.samples import Label, Release, Sample, facts_from_json, facts_to_json
from packsentinel_rules import VersionFacts
from packsentinel_worker.npm_registry import (
    Integrity,
    NpmRegistry,
    NpmVersionMetadata,
    RegistryError,
    parse_version_metadata,
)

MANIFEST_FORMAT = 1


def read_names(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def _release_entry(meta: NpmVersionMetadata) -> dict[str, Any]:
    facts = VersionFacts(
        name=meta.name,
        version=meta.version,
        published_at=meta.published_at,
        package_created_at=meta.package_created_at,
        maintainers=tuple(meta.maintainers),
        has_provenance=meta.has_provenance,
    )
    return {
        "version": meta.version,
        "integrity": str(meta.integrity),
        "tarball_url": meta.tarball_url,
        "has_install_script": meta.has_install_script,
        "facts": facts_to_json(facts),
    }


def resolve(name: str, registry: NpmRegistry) -> dict[str, Any]:
    """Latest release of ``name`` and the release before it, as manifest entries."""
    packument = registry.get_packument(PackageRef(Ecosystem.NPM, name, "0.0.0"))
    latest = (packument.get("dist-tags") or {}).get("latest")
    if not isinstance(latest, str):
        raise RegistryError("bad_metadata", "no latest dist-tag")
    current = parse_version_metadata(PackageRef(Ecosystem.NPM, name, latest), packument)
    entry = {"name": name, **_release_entry(current), "previous": None}
    if current.previous_version:
        ref = PackageRef(Ecosystem.NPM, name, current.previous_version)
        entry["previous"] = _release_entry(parse_version_metadata(ref, packument))
    return entry


def freeze(
    names: Iterable[str], registry: NpmRegistry, *, source: str, workers: int = 8
) -> dict[str, Any]:
    names = list(names)

    def one(name: str) -> dict[str, Any]:
        try:
            return resolve(name, registry)
        except RegistryError as exc:
            return {"name": name, "skipped": exc.reason}

    with ThreadPoolExecutor(workers) as pool:
        results = list(pool.map(one, names))
    return {
        "format": MANIFEST_FORMAT,
        "source": source,
        "registry": registry.base_url,
        "frozen_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "entries": [r for r in results if "skipped" not in r],
        "skipped": [r for r in results if "skipped" in r],
    }


def write_manifest(manifest: dict[str, Any], path: Path) -> None:
    text = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def read_manifest(path: Path) -> dict[str, Any]:
    manifest: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("format") != MANIFEST_FORMAT:
        raise ValueError(f"{path}: unsupported manifest format {manifest.get('format')!r}")
    return manifest


# ----------------------------------------------------------------- tarball cache
def cache_path(cache: Path, integrity: str) -> Path:
    parsed = Integrity.parse(integrity)
    return cache / f"{parsed.algorithm}-{parsed.digest.hex()}.tgz"


def _matches(data: bytes, integrity: str) -> bool:
    parsed = Integrity.parse(integrity)
    return hashlib.new(parsed.algorithm, data).digest() == parsed.digest


def read_cached(cache: Path, integrity: str) -> bytes | None:
    path = cache_path(cache, integrity)
    if not path.exists():
        return None
    data = path.read_bytes()
    return data if _matches(data, integrity) else None


def _releases(manifest: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for entry in manifest["entries"]:
        yield entry["name"], entry
        if entry.get("previous"):
            yield entry["name"], entry["previous"]


def fetch(
    manifest: dict[str, Any],
    registry: NpmRegistry,
    cache: Path,
    *,
    workers: int = 8,
    progress: Callable[[str], None] = lambda _: None,
) -> list[str]:
    """Download every tarball not cached yet. Returns the releases that failed."""
    cache.mkdir(parents=True, exist_ok=True)

    def one(item: tuple[str, dict[str, Any]]) -> str | None:
        name, release = item
        label = f"{name}@{release['version']}"
        if read_cached(cache, release["integrity"]) is not None:
            return None
        meta = NpmVersionMetadata(
            name=name,
            version=release["version"],
            integrity=Integrity.parse(release["integrity"]),
            tarball_url=release["tarball_url"],
            published_at=None,
            package_created_at=None,
            maintainers=[],
            has_provenance=False,
            has_install_script=False,
            previous_version=None,
        )
        try:
            downloaded = registry.download_tarball(meta)  # checks the integrity hash
        except RegistryError as exc:
            return f"{label}: {exc.reason}"
        with downloaded.file:
            path = cache_path(cache, release["integrity"])
            tmp = path.with_suffix(".part")
            tmp.write_bytes(downloaded.file.read())
            tmp.replace(path)
        progress(label)
        return None

    # One download per distinct hash: two writers of one cache file would race.
    unique = {release["integrity"]: (name, release) for name, release in _releases(manifest)}
    with ThreadPoolExecutor(workers) as pool:
        return [f for f in pool.map(one, list(unique.values())) if f]


def _release(name: str, entry: dict[str, Any], cache: Path) -> Release:
    data = read_cached(cache, entry["integrity"])
    if data is None:
        raise FileNotFoundError(f"{name}@{entry['version']} is not cached: run fetch first")
    return Release(facts_from_json(entry["facts"], data), data, bool(entry["has_install_script"]))


def load(manifest: dict[str, Any], cache: Path) -> Iterator[Sample]:
    """Samples from the cache only; never touches the network."""
    for entry in manifest["entries"]:
        name = entry["name"]
        previous = entry.get("previous")
        yield Sample(
            id=f"npm:{name}@{entry['version']}",
            label=Label.BENIGN,
            source="popular",
            group=f"npm:{name}",
            release=_release(name, entry, cache),
            previous=_release(name, previous, cache) if previous else None,
        )
