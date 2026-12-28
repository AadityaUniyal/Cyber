import hashlib
import io
import os
import uuid

import pytest

from packsentinel_core.config import Settings
from packsentinel_core.domain import Ecosystem
from packsentinel_worker.storage import InMemoryArtifactStore, S3ArtifactStore, artifact_key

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
