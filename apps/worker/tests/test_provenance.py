import base64
import copy
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from packsentinel_core.domain import Ecosystem
from packsentinel_core.packages import PackageRef
from packsentinel_worker import provenance
from packsentinel_worker.provenance import verify_provenance

# Real npm attestations for sigstore@3.0.0, published from sigstore/sigstore-js by GitHub
# Actions, and the SHA-512 of that tarball (from the registry's integrity field).
ATTESTATIONS = json.loads(
    (Path(__file__).parent / "data" / "sigstore-3.0.0.attestations.json").read_text("utf-8")
)
SHA512 = (
    "3c73227e187710de25a0c7070b3ea5deffe5bb3813df36bef5ff2cb9b1a078c3"
    "636c98f31f8223fd8a17dc6beefa46a8b894489557531c70911000d87fe66d78"
)
REF = PackageRef(Ecosystem.NPM, "sigstore", "3.0.0")
GITHUB = "https://token.actions.githubusercontent.com"
REPO = "https://github.com/sigstore/sigstore-js"
REPO_DER = base64.b64encode(bytes([0x0C, len(REPO)]) + REPO.encode()).decode()


def answer(**reply: Any) -> provenance.Runner:
    def run(stdin: bytes) -> bytes:
        # The Rekor checkpoint contains an em dash; it must reach Node intact.
        assert "\\u2014" in stdin.decode("ascii")
        return json.dumps(reply).encode()

    return run


VALID = answer(ok=True, issuer=GITHUB, san="x", source_repo_der=REPO_DER)


def test_verified_when_signature_identity_and_digest_hold() -> None:
    result = verify_provenance(ATTESTATIONS, REF, SHA512, VALID)
    assert (result.status, result.source_repo) == ("verified", REPO)


def test_a_different_tarball_is_invalid() -> None:
    result = verify_provenance(ATTESTATIONS, REF, "0" * 128, VALID)
    assert result.status == "invalid"
    assert "digest does not match" in result.detail


def test_a_bundle_for_another_version_is_invalid() -> None:
    other = PackageRef(Ecosystem.NPM, "sigstore", "3.0.1")
    assert verify_provenance(ATTESTATIONS, other, SHA512, VALID).detail == (
        "statement does not name pkg:npm/sigstore@3.0.1"
    )


def test_a_personal_signing_identity_is_invalid() -> None:
    run = answer(ok=True, issuer="https://accounts.google.com", source_repo_der=None)
    result = verify_provenance(ATTESTATIONS, REF, SHA512, run)
    assert result.status == "invalid"
    assert "not a CI workflow" in result.detail


def test_verifier_failures_map_to_invalid_or_unavailable() -> None:
    bad = answer(ok=False, kind="invalid", error="signature mismatch")
    assert verify_provenance(ATTESTATIONS, REF, SHA512, bad).status == "invalid"
    offline = answer(ok=False, kind="unavailable", error="trust root")
    assert verify_provenance(ATTESTATIONS, REF, SHA512, offline).status == "unavailable"

    def missing(_: bytes) -> bytes:
        raise FileNotFoundError("node is not installed")

    assert verify_provenance(ATTESTATIONS, REF, SHA512, missing).status == "unavailable"
    assert verify_provenance(ATTESTATIONS, REF, SHA512, lambda _: b"").status == "unavailable"


def test_missing_slsa_bundle_is_invalid() -> None:
    only_publish = {"attestations": [ATTESTATIONS["attestations"][0]]}
    assert only_publish["attestations"][0]["predicateType"] != provenance.SLSA_PROVENANCE_V1
    assert verify_provenance(only_publish, REF, SHA512, VALID).status == "invalid"


def test_purl_encodes_the_scope() -> None:
    assert provenance.purl(PackageRef(Ecosystem.NPM, "@a/b", "1.0.0")) == "pkg:npm/%40a/b@1.0.0"


# End to end through Node and sigstore-js. Needs `npm ci` in apps/worker/provenance-js and
# network access to Sigstore's TUF repository the first time.
needs_node = pytest.mark.skipif(
    shutil.which("node") is None
    or not (provenance.VERIFIER_SCRIPT.parent / "node_modules").is_dir(),
    reason="Node or the verifier's node_modules is not installed",
)


@needs_node
def test_real_bundle_verifies_and_a_forged_signature_does_not() -> None:
    result = verify_provenance(ATTESTATIONS, REF, SHA512)
    if result.status == "unavailable":
        pytest.skip(f"Sigstore trust root unreachable: {result.detail}")
    assert (result.status, result.source_repo) == ("verified", REPO)

    forged = copy.deepcopy(ATTESTATIONS)
    slsa = next(
        a for a in forged["attestations"] if a["predicateType"] == provenance.SLSA_PROVENANCE_V1
    )
    signature = slsa["bundle"]["dsseEnvelope"]["signatures"][0]
    raw = bytearray(base64.b64decode(signature["sig"]))
    raw[-1] ^= 0x01
    signature["sig"] = base64.b64encode(bytes(raw)).decode()
    assert verify_provenance(forged, REF, SHA512).status == "invalid"
