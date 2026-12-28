"""Content-addressed artifact storage.

Keys are derived from the SHA-512 of the bytes we downloaded and verified, so:
* the same tarball is stored once, however many projects use it;
* a key can never point at different content (cache-poisoning defence, threat model T7).
"""

import re
from typing import IO, Any, Protocol

from packsentinel_core.config import Settings
from packsentinel_core.domain import Ecosystem

_SHA512_HEX = re.compile(r"^[0-9a-f]{128}$")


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
