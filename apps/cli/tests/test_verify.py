import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from packsentinel_cli.main import ExitCode, app
from packsentinel_core import attestation

from .test_scan import mock_api, scan_body, write_lock

runner = CliRunner()
SEED = "cli-signing-seed-" + "y" * 30
TARBALL = b"pretend tarball bytes"


def write_signed(tmp_path: Path, passed: bool = True) -> tuple[Path, Path]:
    digest = hashlib.sha512(TARBALL).hexdigest()
    stmt = attestation.statement(
        subjects=[
            {
                "name": "pkg:npm/good@1.0.0",
                "digest": {"sha512": digest},
                "annotations": {"verdict": "allow"},
            }
        ],
        passed=passed,
        resource_uri="git+https://github.com/acme/shop@abc1234",
        time_verified=datetime(2027, 1, 1, tzinfo=UTC),
        verifier_version="1.1.0",
        policy_uri="https://example.test/policy",
    )
    key = attestation.signing_key(SEED)
    env_path, key_path = tmp_path / "verdict.json", tmp_path / "key.pem"
    env_path.write_text(json.dumps(attestation.sign(stmt, key)), encoding="utf-8")
    key_path.write_text(attestation.public_pem(key.public_key()), encoding="utf-8")
    return env_path, key_path


def test_verify_passes_and_matches_the_tarball(tmp_path: Path) -> None:
    env, key = write_signed(tmp_path)
    tgz = tmp_path / "good-1.0.0.tgz"
    tgz.write_bytes(TARBALL)
    result = runner.invoke(app, ["verify", str(env), "--key", str(key), "--artifact", str(tgz)])
    assert result.exit_code == ExitCode.PASS, result.output
    assert "Signature OK" in result.stdout
    assert "good-1.0.0.tgz: pkg:npm/good@1.0.0 allow" in result.stdout
    assert "Result: PASSED" in result.stdout


def test_a_failed_verdict_exits_like_a_block(tmp_path: Path) -> None:
    env, key = write_signed(tmp_path, passed=False)
    result = runner.invoke(app, ["verify", str(env), "--key", str(key)])
    assert result.exit_code == ExitCode.BLOCK
    assert "Result: FAILED" in result.stdout


def test_tampered_verdict_is_not_verified(tmp_path: Path) -> None:
    env, key = write_signed(tmp_path, passed=False)
    data = json.loads(env.read_text(encoding="utf-8"))
    stmt = json.loads(base64.b64decode(data["payload"]))
    stmt["predicate"]["verificationResult"] = "PASSED"
    data["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
    env.write_text(json.dumps(data), encoding="utf-8")
    result = runner.invoke(app, ["verify", str(env), "--key", str(key)])
    assert result.exit_code == ExitCode.ERROR
    assert "NOT VERIFIED" in result.output


def test_a_tarball_outside_the_verdict_is_not_verified(tmp_path: Path) -> None:
    env, key = write_signed(tmp_path)
    other = tmp_path / "evil.tgz"
    other.write_bytes(b"different bytes")
    result = runner.invoke(app, ["verify", str(env), "--key", str(key), "--artifact", str(other)])
    assert result.exit_code == ExitCode.ERROR
    assert "not covered" in result.output


def test_scan_saves_the_attestation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    envelope = {"payloadType": attestation.PAYLOAD_TYPE, "payload": "", "signatures": []}
    calls = mock_api(monkeypatch, [scan_body("allow", []), envelope])
    out = tmp_path / "verdict.json"
    lock = write_lock(tmp_path)
    result = runner.invoke(app, ["scan", str(lock), "--attestation", str(out)])
    assert result.exit_code == ExitCode.PASS, result.output
    assert calls[-1][1].endswith("/attestation")
    assert json.loads(out.read_text(encoding="utf-8")) == envelope
