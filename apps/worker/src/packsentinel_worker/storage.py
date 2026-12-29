"""Content-addressed artifact storage.

Keys are derived from the SHA-512 of the bytes we downloaded and verified, so:
* the same tarball is stored once, however many projects use it;
* a key can never point at different content (cache-poisoning defence, threat model T7).
"""

import os
import re
import tempfile
from pathlib import Path
from typing import IO, Any, Protocol

from packsentinel_core.config import Settings
from packsentinel_core.domain import Ecosystem

_SHA512_HEX = re.compile(r"^[0-9a-f]{128}$")
_KEY = re.compile(r"^[a-z]+/sha512/[0-9a-f]{2}/[0-9a-f]{128}\.tgz$")


def artifact_key(ecosystem: Ecosystem, sha512_hex: str) -> str:
    if not _SHA512_HEX.fullmatch(sha512_hex):
        raise ValueError("expected a lowercase hex SHA-512 digest")
    return f"{ecosystem.value}/sha512/{sha512_hex[:2]}/{sha512_hex}.tgz"


class ArtifactStore(Protocol):
    def exists(self, key: str) -> bool: ...
    def put(self, key: str, data: IO[bytes], size: int) -> None: ...
    def get(self, key: str) -> bytes: ...


class InMemoryArtifactStore:
    """Test double and local fallback."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def exists(self, key: str) -> bool:
        return key in self.objects

    def put(self, key: str, data: IO[bytes], size: int) -> None:
        self.objects[key] = data.read()

    def get(self, key: str) -> bytes:
        return self.objects[key]


class FilesystemArtifactStore:
    """Tarballs in a local directory, for single-host deployments without object storage.

    Only keys made by ``artifact_key`` are accepted, so a key can never name a path
    outside the root. Writes go to a temporary file first and are renamed into place, so a
    crash never leaves a truncated tarball under a valid key.
    """

    def __init__(self, root: str | Path) -> None:
        self._root = Path(root)
        self._root.mkdir(mode=0o700, parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        if not _KEY.fullmatch(key):
            raise ValueError(f"not an artifact key: {key!r}")
        return self._root / key

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def put(self, key: str, data: IO[bytes], size: int) -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".part")
        try:
            with os.fdopen(fd, "wb") as out:
                while chunk := data.read(1024 * 1024):
                    out.write(chunk)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()


def make_store(settings: Settings) -> ArtifactStore:
    if settings.artifact_store == "filesystem" and settings.artifact_dir:
        return FilesystemArtifactStore(settings.artifact_dir)
    return S3ArtifactStore.from_settings(settings)


class S3ArtifactStore:
    """Any S3-compatible service (SeaweedFS locally, see docs/adr/0007)."""

    def __init__(self, client: Any, bucket: str) -> None:
        self._client = client
        self._bucket = bucket

    @classmethod
    def from_settings(cls, settings: Settings) -> "S3ArtifactStore":
        import boto3  # imported lazily so tests and the API do not need it
        from botocore.config import Config

        client = boto3.client(
            "s3",
            endpoint_url=settings.s3_endpoint_url,
            aws_access_key_id=settings.s3_access_key,
            aws_secret_access_key=settings.s3_secret_key.get_secret_value(),
            region_name="us-east-1",
            config=Config(
                s3={"addressing_style": "path"},
                retries={"max_attempts": 3, "mode": "standard"},
                # Only compute/validate checksums when required: not every S3-compatible
                # server supports the newer default CRC checksums.
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )
        store = cls(client, settings.s3_bucket)
        store.ensure_bucket()
        return store

    def ensure_bucket(self) -> None:
        from botocore.exceptions import ClientError

        try:
            self._client.head_bucket(Bucket=self._bucket)
        except ClientError:
            try:
                self._client.create_bucket(Bucket=self._bucket)
            except ClientError as exc:
                # Worker processes start together on a fresh stack and race to create it.
                code = exc.response.get("Error", {}).get("Code")
                if code not in {"BucketAlreadyOwnedByYou", "BucketAlreadyExists"}:
                    raise

    def exists(self, key: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self._client.head_object(Bucket=self._bucket, Key=key)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in {"404", "NoSuchKey", "NotFound"}:
                return False
            raise
        return True

    def put(self, key: str, data: IO[bytes], size: int) -> None:
        self._client.put_object(
            Bucket=self._bucket,
            Key=key,
            Body=data,
            ContentLength=size,
            ContentType="application/gzip",
        )

    def get(self, key: str) -> bytes:
        body: bytes = self._client.get_object(Bucket=self._bucket, Key=key)["Body"].read()
        return body
