"""Verify npm provenance: proof that a version was built by CI from a named repository.

npm stores a Sigstore bundle with a SLSA provenance statement for versions published with
``--provenance``. The registry's ``dist.attestations`` field only says such a bundle
exists. This module checks the evidence itself:

1. Cryptography, done by ``apps/worker/provenance-js/verify.mjs`` with sigstore-js, the
   library the npm CLI uses: the certificate chains to Sigstore's Fulcio CA, the signing
   event is in the Rekor transparency log, and the DSSE signature is valid. (No
   sigstore-python release accepts the ``intoto`` Rekor entries npm writes; see
   docs/15-security-engine.md.)
2. The certificate was issued to a CI identity (GitHub Actions or GitLab CI), not to a
   person: a stolen npm token used from a laptop cannot obtain one.
3. The signed in-toto statement names this exact package and version, and its SHA-512
   digest equals the tarball PackSentinel downloaded. Without this, a valid bundle for
   a different artifact would pass.
4. The source repository is read from the certificate (a Fulcio-asserted extension),
   not from the statement, which the build itself writes.

Outcomes: ``verified`` (with the source repository), ``invalid`` (evidence present but
wrong: a strong signal), or ``unavailable`` (could not check, e.g. Node or the trust root
was missing; scored as if there were no evidence).
"""

import base64
import binascii
import json
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from packsentinel_core.packages import PackageRef

SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
IN_TOTO_STATEMENT_V1 = "https://in-toto.io/Statement/v1"
IN_TOTO_PAYLOAD = "application/vnd.in-toto+json"
CI_ISSUERS = frozenset({"https://token.actions.githubusercontent.com", "https://gitlab.com"})
VERIFIER_SCRIPT = Path(__file__).resolve().parents[2] / "provenance-js" / "verify.mjs"
TIMEOUT_SECONDS = 60  # the first call fetches Sigstore's trust root over TUF

Status = Literal["verified", "invalid", "unavailable"]
# Takes the verifier's stdin, returns its stdout. Raises OSError or TimeoutExpired.
Runner = Callable[[bytes], bytes]


@dataclass(frozen=True)
class ProvenanceResult:
    status: Status
    source_repo: str | None = None
    detail: str = ""


def node_runner(stdin: bytes) -> bytes:
    node = shutil.which("node")
    if node is None:
        raise FileNotFoundError("node is not installed")
    done = subprocess.run(  # noqa: S603 - fixed program and script, input on stdin only
        [node, str(VERIFIER_SCRIPT)],
        input=stdin,
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    return done.stdout


def _der_utf8(raw: bytes) -> str | None:
    """Decode a DER UTF8String (tag 0x0C), the encoding of Fulcio's v2 extensions."""
    if len(raw) < 2 or raw[0] != 0x0C:
        return None
    length, offset = raw[1], 2
    if length & 0x80:  # long form: the low bits give the number of length bytes
        count = length & 0x7F
        length, offset = int.from_bytes(raw[2 : 2 + count], "big"), 2 + count
    value = raw[offset : offset + length]
    return value.decode("utf-8", "replace") if len(value) == length else None


def purl(ref: PackageRef) -> str:
    """The subject name npm writes into the statement: pkg:npm/%40scope/name@1.0.0."""
    return f"pkg:npm/{ref.name.replace('@', '%40', 1)}@{ref.version}"


def _slsa_bundle(attestations: dict[str, Any]) -> dict[str, Any] | None:
    for entry in attestations.get("attestations") or []:
        if isinstance(entry, dict) and entry.get("predicateType") == SLSA_PROVENANCE_V1:
            bundle = entry.get("bundle")
            return bundle if isinstance(bundle, dict) else None
    return None


def check_statement(bundle: dict[str, Any], ref: PackageRef, sha512_hex: str) -> str | None:
    """Why the signed statement does not describe this tarball, or None if it does."""
    envelope = bundle.get("dsseEnvelope")
    if not isinstance(envelope, dict) or envelope.get("payloadType") != IN_TOTO_PAYLOAD:
        return "not an in-toto DSSE envelope"
    try:
        statement = json.loads(base64.b64decode(envelope.get("payload") or "", validate=True))
    except (binascii.Error, ValueError):
        return "statement is not base64 JSON"
    if not isinstance(statement, dict) or statement.get("_type") != IN_TOTO_STATEMENT_V1:
        return "not an in-toto v1 statement"
    if statement.get("predicateType") != SLSA_PROVENANCE_V1:
        return "not a SLSA v1 provenance statement"
    for subject in statement.get("subject") or []:
        if isinstance(subject, dict) and subject.get("name") == purl(ref):
            digest = (subject.get("digest") or {}).get("sha512")
            if isinstance(digest, str) and digest.lower() == sha512_hex.lower():
                return None
            return "signed digest does not match the downloaded tarball"
    return f"statement does not name {purl(ref)}"


def _source_repo(reply: dict[str, Any]) -> str | None:
    raw = reply.get("source_repo_der")
    if not isinstance(raw, str):
        return None  # certificates issued before Fulcio's v2 extensions
    try:
        return _der_utf8(base64.b64decode(raw, validate=True))
    except binascii.Error:
        return None


def verify_provenance(
    attestations: dict[str, Any], ref: PackageRef, sha512_hex: str, run: Runner = node_runner
) -> ProvenanceResult:
    bundle = _slsa_bundle(attestations)
    if bundle is None:
        return ProvenanceResult("invalid", detail="no SLSA provenance bundle")
    # json.dumps escapes non-ASCII, so the Rekor checkpoint's em dash survives any pipe.
    try:
        reply = json.loads(run(json.dumps({"bundle": bundle}).encode("ascii")))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ProvenanceResult("unavailable", detail=f"verifier: {str(exc)[:160]}")
    except ValueError:
        return ProvenanceResult("unavailable", detail="verifier gave no answer")
    if not isinstance(reply, dict):
        return ProvenanceResult("unavailable", detail="verifier gave no answer")
    if not reply.get("ok"):
        status: Status = "unavailable" if reply.get("kind") == "unavailable" else "invalid"
        return ProvenanceResult(status, detail=str(reply.get("error", ""))[:200])
    repo = _source_repo(reply)
    issuer = reply.get("issuer")
    if issuer not in CI_ISSUERS:
        return ProvenanceResult("invalid", repo, f"signed by {str(issuer)[:80]}, not a CI workflow")
    problem = check_statement(bundle, ref, sha512_hex)
    if problem:
        return ProvenanceResult("invalid", repo, problem)
    return ProvenanceResult("verified", repo, "built and signed by CI; digest matches")
