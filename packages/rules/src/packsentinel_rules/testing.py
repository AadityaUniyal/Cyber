"""Builders for in-memory snapshots (no files, no database). Used by the test suite and
the evaluation harness to describe a package version in a few lines."""

import json
from datetime import UTC, datetime
from typing import Any

from packsentinel_rules import Snapshot, VersionFacts, load_ruleset, snapshot
from packsentinel_rules.engine import PackageContents, PackageFile

RULESET = load_ruleset()
DAY0 = datetime(2020, 1, 1, tzinfo=UTC)


def contents(manifest: dict[str, Any], **files: str) -> PackageContents:
    pkg_files = [PackageFile("package.json", json.dumps(manifest))]
    pkg_files += [PackageFile(path.replace("__", "/"), text) for path, text in files.items()]
    return PackageContents(files=pkg_files, manifest=manifest)


def snap(
    version: str = "1.0.0",
    *,
    name: str = "demo-lib",
    manifest: dict[str, Any] | None = None,
    files: dict[str, str] | None = None,
    **facts: Any,
) -> Snapshot:
    base = {"name": name, "version": version, "repository": "github:acme/demo-lib"}
    return snapshot(
        VersionFacts(name=name, version=version, **facts),
        contents(manifest if manifest is not None else base, **(files or {})),
        RULESET,
    )
