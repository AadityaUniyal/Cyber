"""Publish the demo fixtures to the local registry and write the demo lockfiles.

    python examples/demo-gate/publish.py                  # publish, then write lockfiles
    python examples/demo-gate/publish.py --lockfiles-only # just write lockfiles

Tarballs are built reproducibly (fixed timestamps, owners and order), so the integrity
hashes in the committed lockfiles stay valid. CI rebuilds them and fails on any diff.
Standard library only, so it runs on a bare CI runner.
"""

import argparse
import base64
import gzip
import hashlib
import io
import json
import sys
import tarfile
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlsplit

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
LOCKFILES = HERE / "lockfiles"
NPM_EPOCH = 499162500  # the fixed mtime npm itself writes into tarballs

# Which fixture versions each demo app installs.
APPS = {
    "clean": {"greet-1.0.0", "text-utils-1.0.0"},
    "hijack": {"greet-1.0.0", "text-utils-1.0.1"},
}


def build_tarball(directory: Path) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(p for p in directory.rglob("*") if p.is_file()):
            data = path.read_bytes().replace(b"\r\n", b"\n")  # same bytes on every OS
            info = tarfile.TarInfo(f"package/{path.relative_to(directory).as_posix()}")
            info.size, info.mtime, info.mode = len(data), NPM_EPOCH, 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


class Fixture:
    def __init__(self, directory: Path) -> None:
        self.dir = directory
        self.manifest = json.loads((directory / "package.json").read_text(encoding="utf-8"))
        self.name: str = self.manifest["name"]
        self.version: str = self.manifest["version"]
        self.tarball = build_tarball(directory)
        digest = base64.b64encode(hashlib.sha512(self.tarball).digest()).decode()
        self.integrity = f"sha512-{digest}"
        # npm's publish format still requires a SHA-1 "shasum"; integrity uses SHA-512.
        # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
        self.shasum = hashlib.sha1(self.tarball, usedforsecurity=False).hexdigest()
        self.filename = f"{self.name.split('/')[-1]}-{self.version}.tgz"

    def tarball_url(self, registry: str) -> str:
        return f"{registry}/{self.name}/-/{self.filename}"


def load_fixtures() -> dict[str, Fixture]:
    return {d.name: Fixture(d) for d in sorted(FIXTURES.iterdir()) if d.is_dir()}


def _request(method: str, url: str, body: dict[str, object] | None = None) -> dict[str, object]:
    if urlsplit(url).scheme not in {"http", "https"}:
        raise SystemExit(f"refusing non-HTTP registry URL: {url}")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(  # noqa: S310 - scheme checked above
        url, data=data, method=method, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        payload = resp.read()
    return json.loads(payload) if payload else {}


def publish(fixture: Fixture, registry: str) -> None:
    url = f"{registry}/{quote(fixture.name, safe='@')}"
    try:
        existing = _request("GET", url)
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        existing = {}
    versions = existing.get("versions")
    if isinstance(versions, dict) and fixture.version in versions:
        print(f"  {fixture.name}@{fixture.version} already published")
        return
    version_doc = {
        **fixture.manifest,
        "_id": f"{fixture.name}@{fixture.version}",
        "dist": {
            "integrity": fixture.integrity,
            "shasum": fixture.shasum,
            "tarball": fixture.tarball_url(registry),
        },
    }
    body = {
        "_id": fixture.name,
        "name": fixture.name,
        "description": fixture.manifest.get("description", ""),
        "dist-tags": {"latest": fixture.version},
        "versions": {fixture.version: version_doc},
        "_attachments": {
            fixture.filename: {
                "content_type": "application/octet-stream",
                "data": base64.b64encode(fixture.tarball).decode(),
                "length": len(fixture.tarball),
            }
        },
    }
    _request("PUT", url, body)
    print(f"  published {fixture.name}@{fixture.version}")


def write_lockfiles(fixtures: dict[str, Fixture], lock_registry: str) -> None:
    for app, wanted in APPS.items():
        chosen = [fixtures[key] for key in sorted(wanted)]
        deps = {f.name: f.version for f in chosen}
        packages: dict[str, object] = {
            "": {"name": f"demo-{app}", "version": "1.0.0", "dependencies": deps}
        }
        for f in chosen:
            entry: dict[str, object] = {
                "version": f.version,
                "resolved": f.tarball_url(lock_registry),
                "integrity": f.integrity,
                "license": f.manifest.get("license"),
            }
            if f.manifest.get("dependencies"):
                entry["dependencies"] = f.manifest["dependencies"]
            if f.manifest.get("scripts", {}).get("postinstall"):
                entry["hasInstallScript"] = True
            packages[f"node_modules/{f.name}"] = entry
        lock = {
            "name": f"demo-{app}",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": True,
            "packages": packages,
        }
        out = LOCKFILES / app
        out.mkdir(parents=True, exist_ok=True)
        (out / "package-lock.json").write_text(
            json.dumps(lock, indent=2) + "\n", "utf-8", newline="\n"
        )
        manifest = {
            "name": f"demo-{app}",
            "version": "1.0.0",
            "private": True,
            "dependencies": deps,
        }
        (out / "package.json").write_text(
            json.dumps(manifest, indent=2) + "\n", "utf-8", newline="\n"
        )
        print(f"  wrote lockfiles/{app}/package-lock.json")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--registry", default="http://localhost:4873")
    parser.add_argument(
        "--lock-registry",
        default="http://localhost:4873",
        help="registry origin written into the lockfiles' resolved URLs",
    )
    parser.add_argument("--lockfiles-only", action="store_true")
    args = parser.parse_args()

    fixtures = load_fixtures()
    if not args.lockfiles_only:
        registry = args.registry.rstrip("/")
        print(f"Publishing {len(fixtures)} fixtures to {registry}")
        # Oldest first, so the registry records 1.0.0 before the "hijacked" 1.0.1.
        for key in sorted(fixtures):
            publish(fixtures[key], registry)
    write_lockfiles(fixtures, args.lock_registry.rstrip("/"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
