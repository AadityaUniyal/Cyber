"""Signed scan verdicts (DSSE + in-toto, see packsentinel_core.attestation).

``GET /api/v1/attestation/key`` publishes the public key; anyone can fetch it.
``GET /api/v1/audit/checkpoint`` signs the audit log's current head, for recording
outside the database (docs/15); it reveals only a sequence number and a hash.
``GET /api/v1/scans/{id}/attestation`` returns the scan's verdict signed with the matching
private key. Only finished scans are signed: a pending verdict could still change.

The statement passes when the gate would let the change through (allow or warn). Only
tarballs PackSentinel downloaded and hashed itself become subjects: an entry without a
verified SHA-512 cannot be named by digest, so it is left out rather than guessed.
"""

import hashlib
import json
import uuid
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select

from packsentinel_api.auth import ScanReader
from packsentinel_api.deps import SessionDep
from packsentinel_api.sbom import purl
from packsentinel_api.scans import ScanOut, _scan_out
from packsentinel_core import __version__, attestation
from packsentinel_core.db import AuditLog
from packsentinel_core.db.audit_chain import checkpoint_statement
from packsentinel_core.policy import GateVerdict

router = APIRouter(prefix="/api/v1", tags=["attestation"])

PASSING = {GateVerdict.ALLOW, GateVerdict.WARN}
POLICY_URI = "https://github.com/AadityaUniyal/Cyber/blob/main/docs/07-detection-engine.md"


class KeyOut(BaseModel):
    algorithm: str
    key_id: str
    public_key_pem: str


def _key(request: Request) -> Ed25519PrivateKey:
    seed = request.app.state.settings.signing_seed
    if seed is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="attestations are not enabled")
    return attestation.signing_key(seed.get_secret_value())


def scan_statement(scan: ScanOut) -> dict[str, Any]:
    subjects = [
        {
            "name": purl(item.name, item.version),
            "digest": {"sha512": item.sha512},
            "annotations": {
                "verdict": item.verdict.value,
                "score": item.score,
                "reason": item.reason,
                "advisories": item.advisories,
            },
        }
        for item in scan.items
        if item.version is not None and item.sha512
    ]
    policy = scan.policy.model_dump(mode="json")
    stmt = attestation.statement(
        subjects=subjects,
        passed=scan.verdict in PASSING,
        resource_uri=(
            f"git+https://github.com/{scan.repository}@{scan.commit_sha}"
            if scan.repository and scan.commit_sha
            else f"urn:uuid:{scan.id}"
        ),
        time_verified=scan.created_at,
        verifier_version=__version__,
        policy_uri=POLICY_URI,
    )
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    stmt["predicate"]["policy"]["digest"] = {"sha256": hashlib.sha256(canonical).hexdigest()}
    stmt["predicate"]["verifiedLevels"] = [f"PACKSENTINEL_GATE_{scan.verdict.value.upper()}"]
    return stmt


@router.get("/attestation/key", response_model=KeyOut)
async def get_attestation_key(request: Request) -> KeyOut:
    """The public key that verifies this deployment's scan attestations."""
    public = _key(request).public_key()
    return KeyOut(
        algorithm="ed25519",
        key_id=attestation.key_id(public),
        public_key_pem=attestation.public_pem(public),
    )


@router.get("/scans/{scan_id}/attestation")
async def get_scan_attestation(
    scan_id: uuid.UUID, request: Request, session: SessionDep, principal: ScanReader
) -> dict[str, Any]:
    """The scan's verdict as a signed DSSE envelope holding an in-toto statement."""
    key = _key(request)
    scan = await _scan_out(session, scan_id, principal, final=False)
    if scan.verdict is GateVerdict.PENDING:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="scan is still pending")
    return attestation.sign(scan_statement(scan), key)


@router.get("/audit/checkpoint")
async def get_audit_checkpoint(request: Request, session: SessionDep) -> dict[str, Any]:
    """The audit log's head (sequence number and hash), signed, as a DSSE envelope."""
    key = _key(request)
    head = (
        await session.execute(
            select(AuditLog.seq, AuditLog.entry_hash, AuditLog.created_at)
            .where(AuditLog.seq.is_not(None))
            .order_by(AuditLog.seq.desc())
            .limit(1)
        )
    ).first()
    if head is None or head.entry_hash is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="audit log is empty")
    return attestation.sign(checkpoint_statement(head.seq, head.entry_hash, head.created_at), key)
