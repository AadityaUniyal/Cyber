"""npm registry client: version metadata and verified tarball downloads.

Security properties (docs/10-threat-model.md):
* Only HTTPS URLs on allow-listed hosts are fetched, including tarball URLs taken from
  registry metadata (T6, SSRF). The one exception is the local demo registry
  (``insecure_dev``), which may use plain HTTP and a port, but only on its own origin.
* Response sizes are capped while streaming, before anything is parsed or stored (T4).
* Tarballs are verified against the registry's integrity hash before use (T7).
"""

import base64
import hashlib
import json
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import IO, Any, Protocol
from urllib.parse import urlsplit

import httpx

from packsentinel_core.packages import PackageRef, SemVer

USER_AGENT = "PackSentinel/0.1 (+https://github.com/AadityaUniyal/Cyber)"
MAX_PACKUMENT_BYTES = 64 * 1024 * 1024  # very popular packages have multi-MB metadata
MAX_TARBALL_BYTES = 200 * 1024 * 1024
MAX_ATTESTATION_BYTES = 1024 * 1024  # two Sigstore bundles are a few kB
_CHUNK = 64 * 1024


class _Sink(Protocol):
    def write(self, data: bytes, /) -> int: ...


class RegistryError(Exception):
    """The registry could not provide what we asked for. ``reason`` is a stable code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


@dataclass(frozen=True)
class Integrity:
    """A Subresource-Integrity style hash, e.g. ``sha512-<base64>``."""

    algorithm: str
    digest: bytes

    @classmethod
    def parse(cls, value: str) -> "Integrity":
        algorithm, sep, b64 = value.partition("-")
        if not sep or algorithm not in {"sha512", "sha1"}:
            raise RegistryError("bad_integrity", value[:40])
        try:
            return cls(algorithm, base64.b64decode(b64, validate=True))
        except ValueError as exc:
            raise RegistryError("bad_integrity", value[:40]) from exc

    @classmethod
    def from_sha1_hex(cls, value: str) -> "Integrity":
        try:
            return cls("sha1", bytes.fromhex(value))
        except ValueError as exc:
            raise RegistryError("bad_integrity", value[:40]) from exc

    def __str__(self) -> str:
        return f"{self.algorithm}-{base64.b64encode(self.digest).decode()}"


@dataclass(frozen=True)
class NpmVersionMetadata:
    name: str
    version: str
    integrity: Integrity
    tarball_url: str
    published_at: datetime | None
    package_created_at: datetime | None
    maintainers: list[str]  # names only: emails are personal data we do not need
    has_provenance: bool
    has_install_script: bool
    previous_version: str | None


@dataclass
class DownloadedTarball:
    file: IO[bytes]  # positioned at 0, caller closes
    size: int
    sha512_hex: str


@dataclass
class NpmRegistry:
    client: httpx.Client
    base_url: str = "https://registry.npmjs.org"
    allowed_hosts: Iterable[str] = field(default_factory=lambda: ["registry.npmjs.org"])
    # Demo only: accept exactly base_url's scheme, host and port, HTTP included.
    insecure_dev: bool = False

    def __post_init__(self) -> None:
        self._allowed = frozenset(h.lower() for h in self.allowed_hosts)
        base = urlsplit(self.base_url)
        self._dev_origin = (
            (base.scheme, (base.hostname or "").lower(), base.port) if self.insecure_dev else None
        )
        self._check_url(self.base_url)

    # ----------------------------------------------------------------- helpers
    def _check_url(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.username or parts.password:
            raise RegistryError("disallowed_url", url[:200])
        if self._dev_origin is not None:
            if (parts.scheme, (parts.hostname or "").lower(), parts.port) != self._dev_origin:
                raise RegistryError("disallowed_url", url[:200])
            return
        if parts.scheme != "https" or (parts.hostname or "").lower() not in self._allowed:
            raise RegistryError("disallowed_url", url[:200])
        if parts.port not in (None, 443):
            raise RegistryError("disallowed_url", url[:200])

    def _stream_limited(self, url: str, limit: int, sink: _Sink) -> int:
        self._check_url(url)
        size = 0
        with self.client.stream("GET", url, headers={"User-Agent": USER_AGENT}) as response:
            if response.status_code == 404:
                raise RegistryError("not_found", url[:200])
            if response.status_code != 200:
                raise RegistryError("http_error", f"{response.status_code} for {url[:200]}")
            declared = response.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > limit:
                raise RegistryError("too_large", f"{declared} bytes")
            for chunk in response.iter_bytes(_CHUNK):
                size += len(chunk)
                if size > limit:
                    raise RegistryError("too_large", f"> {limit} bytes")
                sink.write(chunk)
        return size

    # ----------------------------------------------------------------- public API
    def get_packument(self, ref: PackageRef) -> dict[str, Any]:
        with tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024) as buf:
            self._stream_limited(f"{self.base_url}/{ref.registry_path}", MAX_PACKUMENT_BYTES, buf)
            buf.seek(0)
            try:
                data = json.load(buf)
            except ValueError as exc:
                raise RegistryError("bad_metadata", "invalid JSON") from exc
        if not isinstance(data, dict):
            raise RegistryError("bad_metadata", "not an object")
        return data

    def get_attestations(self, ref: PackageRef) -> dict[str, Any]:
        """npm's attestation bundles for a version (SLSA provenance, publish attestation)."""
        escaped = ref.name.replace("/", "%2f")  # npm's escaped form of a scoped name
        url = f"{self.base_url}/-/npm/v1/attestations/{escaped}@{ref.version}"
        with tempfile.SpooledTemporaryFile(max_size=MAX_ATTESTATION_BYTES) as buf:
            self._stream_limited(url, MAX_ATTESTATION_BYTES, buf)
            buf.seek(0)
            try:
                data = json.load(buf)
            except ValueError as exc:
                raise RegistryError("bad_metadata", "invalid attestation JSON") from exc
        if not isinstance(data, dict):
            raise RegistryError("bad_metadata", "attestations: not an object")
        return data

    def get_version(self, ref: PackageRef) -> NpmVersionMetadata:
        return parse_version_metadata(ref, self.get_packument(ref))

    def download_tarball(self, meta: NpmVersionMetadata) -> DownloadedTarball:
        """Download to a temp file and verify the integrity hash. Raises on mismatch."""
        # Ownership passes to the caller via DownloadedTarball, so no context manager here.
        sink: IO[bytes] = tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024)  # noqa: SIM115
        try:
            hasher = _HashingWriter(sink, meta.integrity.algorithm)
            size = self._stream_limited(meta.tarball_url, MAX_TARBALL_BYTES, hasher)
            if hasher.expected_digest() != meta.integrity.digest:
                raise RegistryError("integrity_mismatch", f"{meta.name}@{meta.version}")
            sink.seek(0)
            return DownloadedTarball(file=sink, size=size, sha512_hex=hasher.sha512.hexdigest())
        except BaseException:
            sink.close()
            raise


class _HashingWriter:
    """File-like sink that hashes with SHA-512 (our content address) and the registry's algo."""

    def __init__(self, sink: IO[bytes], algorithm: str) -> None:
        self._sink = sink
        self.sha512 = hashlib.sha512()
        self._other = None if algorithm == "sha512" else hashlib.new(algorithm)

    def write(self, data: bytes) -> int:
        self.sha512.update(data)
        if self._other is not None:
            self._other.update(data)
        return self._sink.write(data)

    def expected_digest(self) -> bytes:
        return (self._other or self.sha512).digest()


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def find_previous_version(version: str, versions: Iterable[str]) -> str | None:
    """Highest published version strictly lower than ``version``.

    Using semver rather than publish time means a 2.x security backport is compared with
    the previous 2.x release, not with whatever 3.x release came out last week.
    """
    current = SemVer.parse(version)
    lower = []
    for v in versions:
        try:
            parsed = SemVer.parse(v)
        except ValueError:
            continue
        if parsed < current and bool(parsed.prerelease) <= bool(current.prerelease):
            lower.append((parsed, v))
    return max(lower)[1] if lower else None


def parse_version_metadata(ref: PackageRef, packument: dict[str, Any]) -> NpmVersionMetadata:
    versions = packument.get("versions")
    if not isinstance(versions, dict) or ref.version not in versions:
        raise RegistryError("version_not_found", str(ref))
    doc = versions[ref.version]
    dist = doc.get("dist") if isinstance(doc, dict) else None
    if not isinstance(dist, dict) or not isinstance(dist.get("tarball"), str):
        raise RegistryError("bad_metadata", "missing dist.tarball")

    if isinstance(dist.get("integrity"), str):
        integrity = Integrity.parse(dist["integrity"])
    elif isinstance(dist.get("shasum"), str):  # very old packages only publish a SHA-1
        integrity = Integrity.from_sha1_hex(dist["shasum"])
    else:
        raise RegistryError("bad_metadata", "no integrity hash")

    raw_times = packument.get("time")
    times: dict[str, Any] = raw_times if isinstance(raw_times, dict) else {}
    maintainers = [
        m["name"]
        for m in doc.get("maintainers") or []
        if isinstance(m, dict) and isinstance(m.get("name"), str)
    ]
    raw_scripts = doc.get("scripts")
    scripts: dict[str, Any] = raw_scripts if isinstance(raw_scripts, dict) else {}
    return NpmVersionMetadata(
        name=ref.name,
        version=ref.version,
        integrity=integrity,
        tarball_url=dist["tarball"],
        published_at=_parse_time(times.get(ref.version)),
        package_created_at=_parse_time(times.get("created")),
        maintainers=maintainers,
        has_provenance=isinstance(dist.get("attestations"), dict),
        has_install_script=any(k in scripts for k in ("preinstall", "install", "postinstall")),
        previous_version=find_previous_version(ref.version, versions.keys()),
    )
