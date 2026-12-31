import base64
import hashlib
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from packsentinel_core.packages import PackageRef
from packsentinel_worker import npm_registry
from packsentinel_worker.npm_registry import (
    Integrity,
    NpmRegistry,
    RegistryError,
    find_previous_version,
)

TARBALL = b"\x1f\x8b fake tarball bytes"
SRI = "sha512-" + base64.b64encode(hashlib.sha512(TARBALL).digest()).decode()
TARBALL_URL = "https://registry.npmjs.org/demo/-/demo-1.1.0.tgz"


def packument(**overrides: Any) -> dict[str, Any]:
    v110: dict[str, Any] = {
        "name": "demo",
        "version": "1.1.0",
        "maintainers": [{"name": "alice", "email": "alice@example.com"}],
        "scripts": {"postinstall": "node setup.js"},
        "dist": {"tarball": TARBALL_URL, "integrity": SRI, "attestations": {"url": "x"}},
    }
    v110["dist"].update(overrides.pop("dist", {}))
    data = {
        "name": "demo",
        "versions": {
            "1.0.0": {"dist": {"tarball": "https://registry.npmjs.org/x.tgz", "shasum": "00"}},
            "1.1.0": v110,
            "2.0.0-beta.1": {},
        },
        "time": {"created": "2020-01-01T00:00:00.000Z", "1.1.0": "2024-05-01T12:00:00.000Z"},
    }
    data.update(overrides)
    return data


def registry(handler: Callable[[httpx.Request], httpx.Response]) -> NpmRegistry:
    return NpmRegistry(client=httpx.Client(transport=httpx.MockTransport(handler)))


def serve(doc: dict[str, Any], tarball: bytes = TARBALL) -> NpmRegistry:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["user-agent"].startswith("PackSentinel/")
        if request.url.path == "/demo":
            return httpx.Response(200, content=json.dumps(doc).encode())
        if str(request.url) == TARBALL_URL:
            return httpx.Response(200, content=tarball)
        return httpx.Response(404)

    return registry(handler)


REF = PackageRef.parse("npm:demo@1.1.0")


def test_parses_version_metadata() -> None:
    meta = serve(packument()).get_version(REF)
    assert str(meta.integrity) == SRI
    assert meta.tarball_url == TARBALL_URL
    assert meta.maintainers == ["alice"]  # email dropped
    assert meta.has_provenance is True
    assert meta.has_install_script is True
    assert meta.previous_version == "1.0.0"
    assert meta.published_at is not None and meta.published_at.year == 2024


def test_downloads_and_verifies_tarball() -> None:
    reg = serve(packument())
    downloaded = reg.download_tarball(reg.get_version(REF))
    with downloaded.file:
        assert downloaded.file.read() == TARBALL
    assert downloaded.size == len(TARBALL)
    assert downloaded.sha512_hex == hashlib.sha512(TARBALL).hexdigest()


def test_tampered_tarball_fails_integrity_check() -> None:
    reg = serve(packument(), tarball=TARBALL + b"backdoor")
    with pytest.raises(RegistryError) as err:
        reg.download_tarball(reg.get_version(REF))
    assert err.value.reason == "integrity_mismatch"


def test_sha1_only_packages_are_verified_with_sha1() -> None:
    sha1 = hashlib.sha1(TARBALL).hexdigest()  # noqa: S324 - verifying legacy npm metadata
    doc = packument(dist={"integrity": None, "shasum": sha1})
    del doc["versions"]["1.1.0"]["dist"]["integrity"]
    reg = serve(doc)
    meta = reg.get_version(REF)
    assert meta.integrity.algorithm == "sha1"
    reg.download_tarball(meta).file.close()


@pytest.mark.parametrize(
    "url",
    [
        "http://registry.npmjs.org/demo/-/demo-1.1.0.tgz",  # plain HTTP
        "https://169.254.169.254/latest/meta-data/",  # cloud metadata (SSRF)
        "https://evil.example/demo.tgz",  # other host
        "https://user:pw@registry.npmjs.org/demo.tgz",  # credentials in URL
        "https://registry.npmjs.org:8443/demo.tgz",  # unexpected port
        "file:///etc/passwd",
    ],
)
def test_refuses_tarball_urls_outside_the_allowlist(url: str) -> None:
    reg = serve(packument(dist={"tarball": url}))
    with pytest.raises(RegistryError) as err:
        reg.download_tarball(reg.get_version(REF))
    assert err.value.reason == "disallowed_url"


def test_unknown_version_and_package() -> None:
    reg = serve(packument())
    with pytest.raises(RegistryError, match="version_not_found"):
        reg.get_version(PackageRef.parse("npm:demo@9.9.9"))
    with pytest.raises(RegistryError, match="not_found"):
        reg.get_version(PackageRef.parse("npm:missing@1.0.0"))


def test_oversized_response_is_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(npm_registry, "MAX_PACKUMENT_BYTES", 1000)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{" + b" " * 5000 + b"}")

    with pytest.raises(RegistryError, match="too_large"):
        registry(handler).get_version(REF)


def test_invalid_json_is_rejected() -> None:
    reg = registry(lambda request: httpx.Response(200, content=b"<html>"))
    with pytest.raises(RegistryError, match="bad_metadata"):
        reg.get_version(REF)


def test_scoped_names_use_encoded_path() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.raw_path.decode())
        return httpx.Response(404)

    with pytest.raises(RegistryError):
        registry(handler).get_version(PackageRef.parse("npm:@types/node@22.0.0"))
    assert seen == ["/@types%2Fnode"]


def test_attestations_are_fetched_from_the_registry_with_an_escaped_name() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.raw_path.decode())
        return httpx.Response(200, json={"attestations": []})

    doc = registry(handler).get_attestations(PackageRef.parse("npm:@sigstore/bundle@3.0.0"))
    assert doc == {"attestations": []}
    assert seen == ["/-/npm/v1/attestations/@sigstore%2fbundle@3.0.0"]
    with pytest.raises(RegistryError):
        registry(lambda r: httpx.Response(200, json=[1])).get_attestations(
            PackageRef.parse("npm:a@1.0.0")
        )


@pytest.mark.parametrize(
    ("version", "versions", "expected"),
    [
        ("1.0.1", ["1.0.0", "1.0.1", "2.0.0"], "1.0.0"),
        ("2.4.1", ["2.4.0", "3.0.0", "3.1.0"], "2.4.0"),  # backport compares within its line
        ("1.0.0", ["1.0.0"], None),  # first release
        ("1.1.0", ["1.0.0", "1.1.0-rc.1", "1.1.0"], "1.0.0"),  # releases skip pre-releases
        ("1.1.0-rc.2", ["1.0.0", "1.1.0-rc.1"], "1.1.0-rc.1"),
    ],
)
def test_find_previous_version(version: str, versions: list[str], expected: str | None) -> None:
    assert find_previous_version(version, versions) == expected


def test_integrity_parsing_rejects_garbage() -> None:
    for bad in ["md5-abc", "sha512", "sha512-!!notbase64!!"]:
        with pytest.raises(RegistryError):
            Integrity.parse(bad)


def test_insecure_dev_registry_accepts_only_its_own_origin() -> None:
    reg = NpmRegistry(
        client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))),
        base_url="http://verdaccio:4873",
        insecure_dev=True,
    )
    reg._check_url("http://verdaccio:4873/@packsentinel-demo/a/-/a-1.0.0.tgz")
    for url in [
        "http://verdaccio:4874/a.tgz",  # other port
        "https://verdaccio:4873/a.tgz",  # other scheme
        "http://registry.npmjs.org/a.tgz",  # other host
        "http://169.254.169.254/latest/meta-data/",
        "http://u:p@verdaccio:4873/a.tgz",
    ]:
        with pytest.raises(RegistryError, match="disallowed_url"):
            reg._check_url(url)


def test_plain_registry_still_refuses_http_even_on_an_allowed_host() -> None:
    with pytest.raises(RegistryError, match="disallowed_url"):
        NpmRegistry(client=httpx.Client(), base_url="http://registry.npmjs.org")
