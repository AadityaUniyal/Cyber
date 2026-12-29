import hashlib
import io
import os
import uuid
from pathlib import Path

import pytest

from packsentinel_core.config import Settings
from packsentinel_core.domain import Ecosystem
from packsentinel_worker.storage import (
    FilesystemArtifactStore,
    InMemoryArtifactStore,
    S3ArtifactStore,
    artifact_key,
    make_store,
)

DIGEST = hashlib.sha512(b"tarball").hexdigest()


def test_artifact_key_is_content_addressed_and_sharded() -> None:
    assert artifact_key(Ecosystem.NPM, DIGEST) == f"npm/sha512/{DIGEST[:2]}/{DIGEST}.tgz"


@pytest.mark.parametrize("bad", ["", "abc", DIGEST.upper(), "../" + DIGEST[3:], DIGEST + "0"])
def test_artifact_key_rejects_non_digests(bad: str) -> None:
    with pytest.raises(ValueError, match="SHA-512"):
        artifact_key(Ecosystem.NPM, bad)


def test_in_memory_store_round_trip() -> None:
    store = InMemoryArtifactStore()
    key = artifact_key(Ecosystem.NPM, DIGEST)
    assert not store.exists(key)
    store.put(key, io.BytesIO(b"tarball"), 7)
    assert store.exists(key)
    assert store.get(key) == b"tarball"


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("PACKSENTINEL_INTEGRATION"),
    reason="set PACKSENTINEL_INTEGRATION=1 with the compose stack running",
)
def test_s3_store_against_real_service() -> None:
    settings = Settings(_env_file=None, s3_bucket=f"test-{uuid.uuid4().hex[:12]}")  # type: ignore[call-arg]
    store = S3ArtifactStore.from_settings(settings)
    key = artifact_key(Ecosystem.NPM, DIGEST)
    assert not store.exists(key)
    store.put(key, io.BytesIO(b"tarball"), 7)
    assert store.exists(key)
    assert store.get(key) == b"tarball"


class _RacingClient:
    """head_bucket says missing, create_bucket says another process just made it."""

    def __init__(self, code: str) -> None:
        self.code = code

    def head_bucket(self, Bucket: str) -> None:
        from botocore.exceptions import ClientError

        raise ClientError({"Error": {"Code": "404"}}, "HeadBucket")

    def create_bucket(self, Bucket: str) -> None:
        from botocore.exceptions import ClientError

        raise ClientError({"Error": {"Code": self.code}}, "CreateBucket")


@pytest.mark.parametrize("code", ["BucketAlreadyOwnedByYou", "BucketAlreadyExists"])
def test_ensure_bucket_tolerates_a_concurrent_create(code: str) -> None:
    S3ArtifactStore(_RacingClient(code), "artifacts").ensure_bucket()


def test_ensure_bucket_still_raises_other_errors() -> None:
    from botocore.exceptions import ClientError

    with pytest.raises(ClientError):
        S3ArtifactStore(_RacingClient("AccessDenied"), "artifacts").ensure_bucket()


def test_filesystem_store_round_trip(tmp_path: Path) -> None:
    store = FilesystemArtifactStore(tmp_path / "artifacts")
    key = artifact_key(Ecosystem.NPM, hashlib.sha512(b"tarball").hexdigest())
    assert not store.exists(key)
    store.put(key, io.BytesIO(b"tarball"), 7)
    assert store.exists(key)
    assert store.get(key) == b"tarball"
    assert list((tmp_path / "artifacts").rglob("*.part")) == []


@pytest.mark.parametrize("key", ["../etc/passwd", "npm/sha512/aa/../../x.tgz", "/abs.tgz", "npm/x"])
def test_filesystem_store_rejects_non_artifact_keys(tmp_path: Path, key: str) -> None:
    store = FilesystemArtifactStore(tmp_path)
    with pytest.raises(ValueError, match="not an artifact key"):
        store.exists(key)


def test_make_store_follows_settings(tmp_path: Path) -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None, artifact_store="filesystem", artifact_dir=str(tmp_path)
    )
    assert isinstance(make_store(settings), FilesystemArtifactStore)
