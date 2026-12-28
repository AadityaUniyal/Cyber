import base64
import hashlib
import json
from pathlib import Path

import httpx
import pytest
import yaml

from packsentinel_eval import external, popular, synthetic
from packsentinel_eval.samples import Label, facts_from_json, facts_to_json, unpacked_size
from packsentinel_worker.npm_registry import NpmRegistry


def write_case(root: Path, *, previous: bool = False) -> Path:
    case = root / "demo-case"
    (case / "current").mkdir(parents=True)
    (case / "current" / "package.json").write_text(
        json.dumps(
            {"name": "demo-pkg", "version": "1.0.1", "scripts": {"postinstall": "node setup.js"}}
        )
    )
    (case / "current" / "setup.js").write_text("console.log('hi')\n")
    meta = {
        "label": "malicious",
        "pattern": "install-exfil",
        "group": "g1",
        "current": {"published_at": "2025-01-02T00:00:00Z", "maintainers": ["new"]},
    }
    if previous:
        (case / "previous").mkdir()
        (case / "previous" / "package.json").write_text(
            json.dumps({"name": "demo-pkg", "version": "1.0.0"})
        )
        meta["previous"] = {"published_at": "2024-01-02T00:00:00Z", "maintainers": ["old"]}
    (case / "case.yaml").write_text(yaml.safe_dump(meta))
    return case


def test_synthetic_tarball_is_reproducible(tmp_path: Path) -> None:
    case = write_case(tmp_path)
    first = synthetic.build_tarball(case / "current")
    assert first == synthetic.build_tarball(case / "current")
    files = (case / "current").iterdir()
    assert unpacked_size(first) == sum(len(f.read_bytes()) for f in files)


def test_synthetic_case_loads_facts_and_previous(tmp_path: Path) -> None:
    sample = synthetic.load_case(write_case(tmp_path, previous=True))
    assert sample.id == "synthetic:demo-case"
    assert sample.label is Label.MALICIOUS
    assert sample.group == "g1"
    assert sample.release.has_install_script
    assert sample.release.facts.name == "demo-pkg"
    assert sample.release.facts.maintainers == ("new",)
    assert sample.previous is not None
    assert sample.previous.facts.version == "1.0.0"
    assert not sample.previous.has_install_script


def test_facts_round_trip() -> None:
    data = {
        "name": "a",
        "version": "1.0.0",
        "published_at": "2025-01-02T00:00:00+00:00",
        "package_created_at": None,
        "maintainers": ["m"],
        "has_provenance": True,
    }
    assert facts_to_json(facts_from_json(data)) == data


def test_unpacked_size_of_garbage_is_none() -> None:
    assert unpacked_size(b"not a tarball") is None


# ----------------------------------------------------------------- popular set
def registry_for(tarballs: dict[str, bytes]) -> NpmRegistry:
    def sri(data: bytes) -> str:
        return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()

    packument = {
        "dist-tags": {"latest": "2.0.0"},
        "time": {
            "created": "2020-01-01T00:00:00Z",
            "1.0.0": "2020-01-01T00:00:00Z",
            "2.0.0": "2024-01-01T00:00:00Z",
        },
        "versions": {
            v: {
                "maintainers": [{"name": "m"}],
                "dist": {
                    "tarball": f"https://registry.npmjs.org/lib/-/lib-{v}.tgz",
                    "integrity": sri(tarballs[v]),
                },
            }
            for v in ("1.0.0", "2.0.0")
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/lib":
            return httpx.Response(200, json=packument)
        for v, data in tarballs.items():
            if path.endswith(f"lib-{v}.tgz"):
                return httpx.Response(200, content=data)
        return httpx.Response(404)

    return NpmRegistry(httpx.Client(transport=httpx.MockTransport(handler)))


def test_freeze_fetch_load(tmp_path: Path) -> None:
    case = write_case(tmp_path)
    data = synthetic.build_tarball(case / "current")
    tarballs = {"1.0.0": data, "2.0.0": data}  # identical bytes share one cache entry
    registry = registry_for(tarballs)
    manifest = popular.freeze(["lib", "missing"], registry, source="test")
    assert [e["name"] for e in manifest["entries"]] == ["lib"]
    assert manifest["skipped"] == [{"name": "missing", "skipped": "not_found"}]
    entry = manifest["entries"][0]
    assert entry["version"] == "2.0.0" and entry["previous"]["version"] == "1.0.0"

    path = tmp_path / "manifest.json"
    popular.write_manifest(manifest, path)
    manifest = popular.read_manifest(path)
    cache = tmp_path / "cache"
    with pytest.raises(FileNotFoundError):
        list(popular.load(manifest, cache))
    assert popular.fetch(manifest, registry, cache) == []
    (sample,) = popular.load(manifest, cache)
    assert sample.id == "npm:lib@2.0.0"
    assert sample.label is Label.BENIGN
    assert sample.previous is not None and sample.previous.facts.version == "1.0.0"
    assert sample.release.facts.package_created_at is not None


def test_corrupt_cache_entry_is_ignored(tmp_path: Path) -> None:
    data = b"payload"
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    path = popular.cache_path(tmp_path, integrity)
    path.write_bytes(b"tampered")
    assert popular.read_cached(tmp_path, integrity) is None
    path.write_bytes(data)
    assert popular.read_cached(tmp_path, integrity) == data


# ----------------------------------------------------------------- external set
@pytest.mark.parametrize(
    ("platform", "env"),
    [
        ("win32", {"PACKSENTINEL_EVAL_ISOLATED_HOST": "1"}),
        ("linux", {}),
        ("linux", {"PACKSENTINEL_EVAL_ISOLATED_HOST": "yes"}),
    ],
)
def test_external_refuses_outside_isolated_host(platform: str, env: dict[str, str]) -> None:
    with pytest.raises(external.NotIsolatedError):
        external.require_isolated_host(platform, env)


def test_external_accepts_isolated_linux() -> None:
    external.require_isolated_host("linux", {"PACKSENTINEL_EVAL_ISOLATED_HOST": "1"})
