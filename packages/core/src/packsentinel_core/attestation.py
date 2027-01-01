"""Signed verdicts: a scan result as an in-toto statement in a DSSE envelope (Ed25519).

Anyone holding PackSentinel's public key can check, offline and without trusting the
API or its database, that a verdict was issued by this deployment and not edited since.

- Statement: in-toto v1 (https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
  with the SLSA Verification Summary predicate
  (https://slsa.dev/spec/v1.0/verification_summary). Subjects are the tarballs
  PackSentinel downloaded and hashed itself, named by package URL; each carries its
  verdict and score as annotations.
- Envelope: DSSE v1 (https://github.com/secure-systems-lab/dsse/blob/master/protocol.md).
  The signature covers PAE(payloadType, payload), never the JSON text alone, so a
  payload cannot be replayed under another type.
- Key: Ed25519 from a secret seed via SHA-256 with a domain label, so a hosting
  platform's generated secret becomes a stable key. The key id is the SHA-256 of the raw
  public key.
"""

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://slsa.dev/verification_summary/v1"
VERIFIER_ID = "https://github.com/AadityaUniyal/Cyber"
MIN_SEED_LENGTH = 32


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding: what the signature actually covers."""
    t = payload_type.encode()
    return b"DSSEv1 %d %b %d %b" % (len(t), t, len(payload), payload)


def signing_key(seed: str) -> Ed25519PrivateKey:
    if len(seed) < MIN_SEED_LENGTH:
        raise ValueError(f"signing seed must be at least {MIN_SEED_LENGTH} characters")
    raw = hashlib.sha256(b"packsentinel-signing-key:" + seed.encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(raw)


def _raw(public: Ed25519PublicKey) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(public: Ed25519PublicKey) -> str:
    return hashlib.sha256(_raw(public)).hexdigest()


def public_pem(public: Ed25519PublicKey) -> str:
    return public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def load_public_pem(pem: str | bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem.encode() if isinstance(pem, str) else pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    return key


def statement(
    *,
    subjects: list[dict[str, Any]],
    passed: bool,
    resource_uri: str,
    time_verified: datetime,
    verifier_version: str,
    policy_uri: str,
) -> dict[str, Any]:
    return {
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "verifier": {"id": VERIFIER_ID, "version": {"packsentinel": verifier_version}},
            "timeVerified": time_verified.isoformat(),
            "resourceUri": resource_uri,
            "policy": {"uri": policy_uri},
            "verificationResult": "PASSED" if passed else "FAILED",
            "verifiedLevels": [],
        },
    }


def sign(payload: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(body).decode(),
        "signatures": [
            {
                "keyid": key_id(key.public_key()),
                "sig": base64.b64encode(key.sign(pae(PAYLOAD_TYPE, body))).decode(),
            }
        ],
    }


class VerificationError(Exception):
    pass


@dataclass(frozen=True)
class Verified:
    key_id: str
    statement: dict[str, Any]


def verify(envelope: dict[str, Any], public: Ed25519PublicKey) -> Verified:
    """Check the envelope is signed by ``public`` and holds an in-toto statement.

    Raises VerificationError otherwise. Only signatures whose key id matches are tried,
    and any one valid signature is enough (DSSE allows several signers).
    """
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        raise VerificationError(f"unexpected payload type {envelope.get('payloadType')!r}")
    try:
        body = base64.b64decode(envelope["payload"], validate=True)
        sigs = [
            (s["keyid"], base64.b64decode(s["sig"], validate=True)) for s in envelope["signatures"]
        ]
    except (KeyError, TypeError, ValueError) as exc:
        raise VerificationError(f"malformed envelope: {exc}") from exc
    kid = key_id(public)
    for sig_kid, sig in sigs:
        if sig_kid != kid:
            continue
        try:
            public.verify(sig, pae(PAYLOAD_TYPE, body))
        except InvalidSignature:
            continue
        data = json.loads(body)
        if data.get("_type") != STATEMENT_TYPE:
            raise VerificationError("signed payload is not an in-toto v1 statement")
        return Verified(kid, data)
    raise VerificationError(f"no valid signature from key {kid}")
