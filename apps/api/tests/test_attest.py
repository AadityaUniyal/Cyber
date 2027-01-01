import base64
import json
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from packsentinel_api.deps import InMemoryDispatcher
from packsentinel_api.main import create_app
from packsentinel_api.ratelimit import InMemoryLimiter
from packsentinel_core import attestation
from packsentinel_core.config import Settings
from packsentinel_core.db import AuditLog, Package, PackageVersion, verify_chain
from packsentinel_core.db.audit_chain import checkpoint_of

from .test_scans import URL, finish, pkg

SEED = "test-signing-seed-" + "x" * 30
DIGEST = "cd" * 64


@pytest.fixture
def signer(db_path: Path, dispatcher: InMemoryDispatcher) -> Iterator[TestClient]:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        database_url=SecretStr(f"sqlite+aiosqlite:///{db_path.as_posix()}"),
        signing_seed=SecretStr(SEED),
    )
    app = create_app(settings, dispatcher=dispatcher, limiter=InMemoryLimiter())
    with TestClient(app) as test_client:
        yield test_client


def _set_digest(db_path: Path, name: str) -> None:
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        row = session.scalars(
            select(PackageVersion).join(Package).where(Package.name == name)
        ).one()
        row.sha512 = DIGEST
        session.commit()


def _finished_scan(client: TestClient, db_path: Path, score: int) -> str:
    body = {
        "repository": "acme/shop",
        "commit_sha": "abc1234",
        "packages": [pkg("left-pad", "1.3.0")],
    }
    scan_id: str = client.post(URL, json=body).json()["id"]
    finish(db_path, "left-pad", "1.3.0", score=score)
    _set_digest(db_path, "left-pad")
    return scan_id


def test_published_key_verifies_a_blocked_scan(signer: TestClient, db_path: Path) -> None:
    scan_id = _finished_scan(signer, db_path, score=90)
    key = signer.get("/api/v1/attestation/key").json()
    assert key["algorithm"] == "ed25519"
    public = attestation.load_public_pem(key["public_key_pem"])
    assert attestation.key_id(public) == key["key_id"]

    envelope = signer.get(f"{URL}/{scan_id}/attestation").json()
    stmt = attestation.verify(envelope, public).statement
    predicate = stmt["predicate"]
    assert predicate["verificationResult"] == "FAILED"
    assert predicate["verifiedLevels"] == ["PACKSENTINEL_GATE_BLOCK"]
    assert predicate["resourceUri"] == "git+https://github.com/acme/shop@abc1234"
    assert len(predicate["policy"]["digest"]["sha256"]) == 64
    assert stmt["subject"] == [
        {
            "name": "pkg:npm/left-pad@1.3.0",
            "digest": {"sha512": DIGEST},
            "annotations": {
                "verdict": "block",
                "score": 90,
                "reason": stmt["subject"][0]["annotations"]["reason"],
                "advisories": [],
            },
        }
    ]


def test_allowed_scan_passes_and_tampering_breaks_it(signer: TestClient, db_path: Path) -> None:
    scan_id = _finished_scan(signer, db_path, score=0)
    envelope = signer.get(f"{URL}/{scan_id}/attestation").json()
    public = attestation.signing_key(SEED).public_key()
    assert attestation.verify(envelope, public).statement["predicate"]["verificationResult"] == (
        "PASSED"
    )
    data = json.loads(base64.b64decode(envelope["payload"]))
    data["subject"][0]["digest"]["sha512"] = "00" * 64  # swap in another tarball
    envelope["payload"] = base64.b64encode(json.dumps(data).encode()).decode()
    with pytest.raises(attestation.VerificationError):
        attestation.verify(envelope, public)


def test_pending_scan_is_not_signed(signer: TestClient) -> None:
    scan_id = signer.post(URL, json={"packages": [pkg("left-pad", "1.3.0")]}).json()["id"]
    assert signer.get(f"{URL}/{scan_id}/attestation").status_code == 409


def test_unknown_scan_is_404(signer: TestClient) -> None:
    assert signer.get(f"{URL}/{uuid.uuid4()}/attestation").status_code == 404


def test_without_a_seed_attestations_are_off(client: TestClient) -> None:
    assert client.get("/api/v1/attestation/key").status_code == 404
    scan_id = client.post(URL, json={"packages": [pkg("left-pad", "1.3.0")]}).json()["id"]
    assert client.get(f"{URL}/{scan_id}/attestation").status_code == 404


def test_audit_checkpoint_is_signed_and_matches_the_chain_head(
    signer: TestClient, db_path: Path
) -> None:
    assert signer.get("/api/v1/audit/checkpoint").status_code == 404  # nothing logged yet
    signer.post(URL, json={"packages": [pkg("left-pad", "1.3.0")]})  # writes scan.create
    envelope = signer.get("/api/v1/audit/checkpoint").json()
    stmt = attestation.verify(envelope, attestation.signing_key(SEED).public_key()).statement
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        report = verify_chain(session.scalars(select(AuditLog)))
    assert checkpoint_of(stmt) == (report.head_seq, report.head_hash)
