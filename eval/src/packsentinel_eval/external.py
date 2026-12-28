"""Real-world samples (e.g. a malicious-package dataset) prepared by hand on an isolated host.

Real malware is never downloaded or opened on a developer machine (docs/10, docs/11). This
loader refuses to run unless it is on Linux and ``PACKSENTINEL_EVAL_ISOLATED_HOST=1`` is
set, which the operator sets only on the disposable sandbox host. It never downloads or
decrypts anything: the operator places already-unpacked ``.tgz`` files in a directory with
a ``manifest.json``:

    {"samples": [{"file": "a.tgz", "label": "malicious", "group": "campaign-x",
                  "name": "pkg", "version": "1.0.0", "published_at": "2025-09-08T00:00:00Z",
                  "package_created_at": null, "maintainers": [], "pattern": "install-exfil",
                  "previous_file": null}]}

Only static, metadata and diff rules read the files; nothing is executed.
"""

import gzip
import io
import json
import os
import sys
import tarfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from packsentinel_eval.samples import Label, Release, Sample, facts_from_json
from packsentinel_eval.synthetic import INSTALL_SCRIPTS

ISOLATION_ENV = "PACKSENTINEL_EVAL_ISOLATED_HOST"


class NotIsolatedError(RuntimeError):
    pass


def require_isolated_host(platform: str = sys.platform, env: dict[str, str] | None = None) -> None:
    env = os.environ.copy() if env is None else env
    if platform != "linux" or env.get(ISOLATION_ENV) != "1":
        raise NotIsolatedError(
            f"real samples are opened only on the isolated Linux sandbox host "
            f"(set {ISOLATION_ENV}=1 there, never on a workstation)"
        )


def _has_install_script(tarball: bytes) -> bool:
    with (
        gzip.GzipFile(fileobj=io.BytesIO(tarball)) as gz,
        tarfile.open(fileobj=gz, mode="r|") as tar,
    ):
        for member in tar:
            if (
                member.isfile()
                and member.name.count("/") == 1
                and member.name.endswith("/package.json")
            ):
                handle = tar.extractfile(member)
                if handle is None:
                    return False
                try:
                    scripts = json.loads(handle.read(1024 * 1024)).get("scripts") or {}
                except (ValueError, AttributeError):
                    return False
                return isinstance(scripts, dict) and any(k in scripts for k in INSTALL_SCRIPTS)
    return False


def _release(root: Path, file: str, facts: dict[str, Any]) -> Release:
    data = (root / file).read_bytes()
    return Release(facts_from_json(facts, data), data, _has_install_script(data))


def load(root: Path) -> Iterator[Sample]:
    require_isolated_host()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    for item in manifest["samples"]:
        facts = {
            k: item.get(k)
            for k in ("name", "version", "published_at", "package_created_at", "maintainers")
        }
        previous = None
        if item.get("previous_file"):
            prev_facts = {**facts, **(item.get("previous") or {})}
            previous = _release(root, item["previous_file"], prev_facts)
        yield Sample(
            id=f"external:{item['name']}@{item['version']}",
            label=Label(item["label"]),
            source="external",
            group=str(item.get("group") or item["name"]),
            release=_release(root, item["file"], facts),
            previous=previous,
            pattern=str(item.get("pattern") or ""),
        )
