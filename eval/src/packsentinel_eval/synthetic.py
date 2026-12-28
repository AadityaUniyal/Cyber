"""Synthetic malicious set: harmless packages that reproduce publicly reported attack
patterns. Every network target is a reserved name (``.invalid``, ``.test``, ``.example``)
and nothing here is ever executed by the harness: only the static, metadata and diff
rules read it.

Layout of one case, ``fixtures/synthetic/<case>/``:

- ``case.yaml``: label, pattern, group, what it is modelled on, registry facts
- ``current/``: the release to score (``package.json`` names it)
- ``previous/``: optional release before it, for hijack-style cases
"""

import gzip
import io
import json
import tarfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

from packsentinel_eval.samples import Label, Release, Sample, facts_from_json

NPM_EPOCH = 499162500  # the fixed mtime npm writes into tarballs
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")


def build_tarball(directory: Path) -> bytes:
    """A reproducible npm-style tarball: ``package/`` prefix, fixed times and owners."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(p for p in directory.rglob("*") if p.is_file()):
            data = path.read_bytes()
            info = tarfile.TarInfo("package/" + path.relative_to(directory).as_posix())
            info.size, info.mtime, info.mode = len(data), NPM_EPOCH, 0o644
            info.uid = info.gid = 0
            tar.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def _release(directory: Path, meta: dict[str, Any]) -> Release:
    manifest = json.loads((directory / "package.json").read_text(encoding="utf-8"))
    scripts = manifest.get("scripts") or {}
    tarball = build_tarball(directory)
    facts = facts_from_json(
        {**meta, "name": manifest["name"], "version": manifest["version"]}, tarball
    )
    return Release(facts, tarball, any(k in scripts for k in INSTALL_SCRIPTS))


def load_case(case_dir: Path) -> Sample:
    case = yaml.safe_load((case_dir / "case.yaml").read_text(encoding="utf-8"))
    previous_dir = case_dir / "previous"
    previous = None
    if previous_dir.is_dir():
        previous = _release(previous_dir, case.get("previous") or {})
    return Sample(
        id=f"synthetic:{case_dir.name}",
        label=Label(case["label"]),
        source="synthetic",
        group=str(case.get("group") or case_dir.name),
        release=_release(case_dir / "current", case.get("current") or {}),
        previous=previous,
        pattern=str(case.get("pattern") or ""),
    )


def load(root: Path) -> Iterator[Sample]:
    if not root.is_dir():
        return
    for case_dir in sorted(p for p in root.iterdir() if (p / "case.yaml").is_file()):
        yield load_case(case_dir)
