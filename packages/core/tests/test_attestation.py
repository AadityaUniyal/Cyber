import base64
import json
import shutil
import subprocess
from datetime import UTC, datetime
from typing import Any

import pytest

from packsentinel_core import attestation as att

SEED = "s" * 40


def envelope(passed: bool = True) -> dict[str, Any]:
    stmt = att.statement(
        subjects=[{"name": "pkg:npm/left-pad@1.3.0", "digest": {"sha512": "ab" * 64}}],
        passed=passed,
        resource_uri="urn:uuid:00000000-0000-0000-0000-000000000001",
        time_verified=datetime(2027, 1, 1, tzinfo=UTC),
        verifier_version="1.1.0",
        policy_uri="https://example.test/policy",
    )
    return att.sign(stmt, att.signing_key(SEED))


def test_pae_matches_the_dsse_spec_example() -> None:
    # protocol.md: PAE("http://example.com/HelloWorld", "hello world")
    assert (
        att.pae("http://example.com/HelloWorld", b"hello world")
        == b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    )


def test_signed_statement_verifies_and_round_trips() -> None:
    key = att.signing_key(SEED).public_key()
    result = att.verify(envelope(), key)
    assert result.key_id == att.key_id(key)
    assert result.statement["predicateType"] == att.PREDICATE_TYPE
    assert result.statement["predicate"]["verificationResult"] == "PASSED"
    assert result.statement["subject"][0]["name"] == "pkg:npm/left-pad@1.3.0"


def test_same_seed_gives_same_key_and_different_seed_does_not() -> None:
    a = att.key_id(att.signing_key(SEED).public_key())
    assert a == att.key_id(att.signing_key(SEED).public_key())
    assert a != att.key_id(att.signing_key("t" * 40).public_key())


def test_edited_payload_is_rejected() -> None:
    env = envelope(passed=False)
    data = json.loads(base64.b64decode(env["payload"]))
    data["predicate"]["verificationResult"] = "PASSED"  # attacker flips the verdict
    env["payload"] = base64.b64encode(json.dumps(data).encode()).decode()
    with pytest.raises(att.VerificationError, match="no valid signature"):
        att.verify(env, att.signing_key(SEED).public_key())


def test_other_key_and_other_payload_type_are_rejected() -> None:
    other = att.signing_key("t" * 40).public_key()
    with pytest.raises(att.VerificationError, match="no valid signature"):
        att.verify(envelope(), other)
    env = {**envelope(), "payloadType": "text/plain"}
    with pytest.raises(att.VerificationError, match="payload type"):
        att.verify(env, att.signing_key(SEED).public_key())


def test_a_forged_signature_under_the_right_key_id_is_rejected() -> None:
    env = envelope()
    env["signatures"][0]["sig"] = base64.b64encode(b"\0" * 64).decode()
    with pytest.raises(att.VerificationError):
        att.verify(env, att.signing_key(SEED).public_key())


def test_malformed_envelope_and_short_seed() -> None:
    with pytest.raises(att.VerificationError, match="malformed"):
        att.verify({"payloadType": att.PAYLOAD_TYPE}, att.signing_key(SEED).public_key())
    with pytest.raises(ValueError, match="at least"):
        att.signing_key("short")


def test_public_key_pem_round_trips() -> None:
    key = att.signing_key(SEED).public_key()
    assert att.key_id(att.load_public_pem(att.public_pem(key))) == att.key_id(key)


# Independent check: Node's OpenSSL-backed Ed25519 verifies our DSSE signature over PAE.
NODE_VERIFY = r"""
const crypto = require("crypto");
const [env, pem] = JSON.parse(require("fs").readFileSync(0, "utf8"));
const body = Buffer.from(env.payload, "base64");
const t = Buffer.from(env.payloadType);
const pae = Buffer.concat([Buffer.from(`DSSEv1 ${t.length} `), t,
  Buffer.from(` ${body.length} `), body]);
const ok = crypto.verify(null, pae, pem, Buffer.from(env.signatures[0].sig, "base64"));
process.stdout.write(ok ? "ok" : "bad");
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_node_crypto_verifies_the_envelope_independently() -> None:
    pem = att.public_pem(att.signing_key(SEED).public_key())
    out = subprocess.run(  # noqa: S603 - fixed program and script
        [shutil.which("node") or "node", "-e", NODE_VERIFY],
        input=json.dumps([envelope(), pem]),
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout == "ok"
