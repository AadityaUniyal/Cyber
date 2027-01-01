import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from packsentinel_api import admin
from packsentinel_core import attestation
from packsentinel_core.apikeys import derive_key, hash_key
from packsentinel_core.db import ApiKey, AuditLog, verify_chain
from packsentinel_core.db.audit_chain import GENESIS, checkpoint_statement, entry_hash


@pytest.fixture
def sessions(db_path: Path) -> sessionmaker[Session]:
    return sessionmaker(create_engine(f"sqlite:///{db_path.as_posix()}"), expire_on_commit=False)


def test_key_lifecycle(sessions: sessionmaker[Session], capsys: pytest.CaptureFixture[str]) -> None:
    assert admin.run(["create-org", "acme"], sessions) == 0
    assert (
        admin.run(
            [
                "create-key",
                "--org",
                "acme",
                "--name",
                "ci",
                "--scopes",
                "scan:write, scan:read",
                "--expires-days",
                "30",
            ],
            sessions,
        )
        == 0
    )
    key = capsys.readouterr().out.strip().splitlines()[-1]
    with sessions() as session:
        row = session.scalars(select(ApiKey)).one()
        assert row.key_hash == hash_key(key)
        assert row.scopes == ["scan:read", "scan:write"]
        assert row.expires_at is not None
    assert admin.run(["list-keys", "--org", "acme"], sessions) == 0
    listing = capsys.readouterr().out
    assert row.prefix in listing and key not in listing
    assert admin.run(["revoke-key", row.prefix], sessions) == 0
    with sessions() as session:
        assert session.scalars(select(ApiKey)).one().revoked_at is not None
        actions = [
            a.action for a in session.scalars(select(AuditLog).order_by(AuditLog.created_at))
        ]
    assert sorted(actions) == ["api_key.create", "api_key.revoke", "org.create"]


@pytest.mark.parametrize(
    "argv",
    [
        ["create-key", "--org", "nobody", "--name", "x", "--scopes", "scan:read"],
        ["create-key", "--org", "acme", "--name", "x", "--scopes", "root"],
        ["create-org", "acme"],
        ["revoke-key", "psk_missing0"],
    ],
)
def test_errors_exit_1(sessions: sessionmaker[Session], argv: list[str]) -> None:
    admin.run(["create-org", "acme"], sessions)
    assert admin.run(argv, sessions) == 1


def test_ensure_key_is_idempotent_and_reads_the_seed_from_the_environment(
    sessions: sessionmaker[Session],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed = "s" * 40
    monkeypatch.setenv("DEMO_SEED", seed)
    argv = [
        "ensure-key",
        "--org",
        "demo",
        "--name",
        "dashboard",
        "--scopes",
        "package:read,scan:read",
        "--seed-env",
        "DEMO_SEED",
    ]
    assert admin.run(argv, sessions) == 0
    assert admin.run(argv, sessions) == 0
    out = capsys.readouterr().out
    assert "registered" in out and "already registered" in out
    assert seed not in out and derive_key(seed) not in out  # only the display prefix
    with sessions() as session:
        (row,) = session.scalars(select(ApiKey)).all()
        assert row.key_hash == hash_key(derive_key(seed))
        assert row.scopes == ["package:read", "scan:read"]


def test_ensure_key_refuses_a_missing_or_short_seed(
    sessions: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DEMO_SEED", "short")
    argv = [
        "ensure-key",
        "--org",
        "demo",
        "--name",
        "d",
        "--scopes",
        "package:read",
        "--seed-env",
        "DEMO_SEED",
    ]
    assert admin.run(argv, sessions) == 1
    monkeypatch.delenv("DEMO_SEED")
    assert admin.run(argv, sessions) == 1


def test_verify_audit_reports_the_head_and_detects_tampering(
    sessions: sessionmaker[Session], capsys: pytest.CaptureFixture[str]
) -> None:
    assert admin.run(["create-org", "acme"], sessions) == 0
    assert admin.run(["create-org", "beta"], sessions) == 0
    capsys.readouterr()
    assert admin.run(["verify-audit"], sessions) == 0
    out = capsys.readouterr().out
    assert "audit chain intact: 2 entries" in out
    assert out.splitlines()[-1].startswith("head: 2 ")

    with sessions() as session:
        entry = session.scalars(select(AuditLog).where(AuditLog.seq == 1)).one()
        entry.target = "forged"
        session.commit()
    assert admin.run(["verify-audit"], sessions) == 1
    assert "broken at entry 1" in capsys.readouterr().err


def test_verify_audit_checks_signed_checkpoints(
    sessions: sessionmaker[Session], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    key = attestation.signing_key("admin-test-seed-" + "z" * 30)
    key_file = tmp_path / "key.pem"
    key_file.write_text(attestation.public_pem(key.public_key()), encoding="utf-8")
    assert admin.run(["create-org", "acme"], sessions) == 0
    with sessions() as session:
        head = verify_chain(session.scalars(select(AuditLog)))
    stmt = checkpoint_statement(head.head_seq or 0, head.head_hash or "", datetime.now(UTC))
    cp = tmp_path / "cp.json"
    cp.write_text(json.dumps(attestation.sign(stmt, key)), encoding="utf-8")
    args = ["verify-audit", "--checkpoint", str(cp), "--key", str(key_file)]

    assert admin.run(["create-org", "beta"], sessions) == 0
    capsys.readouterr()
    assert admin.run(args, sessions) == 0
    assert "consistent with 1 recorded checkpoint(s)" in capsys.readouterr().out

    # Rewrite history and re-hash the whole chain: alone it verifies again.
    with sessions() as session:
        rows = sorted(session.scalars(select(AuditLog)), key=lambda e: e.seq or 0)
        rows[0].target = "forged"
        prev = GENESIS
        for e in rows:
            e.prev_hash = prev
            e.entry_hash = prev = entry_hash(prev, e)
        session.commit()
    assert admin.run(["verify-audit"], sessions) == 0
    capsys.readouterr()
    assert admin.run(args, sessions) == 1
    assert "contradicts recorded head(s) 1" in capsys.readouterr().err


def test_verify_audit_rejects_unsigned_or_keyless_checkpoints(
    sessions: sessionmaker[Session], capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    cp = tmp_path / "cp.json"
    cp.write_text("{}", encoding="utf-8")
    assert admin.run(["verify-audit", "--checkpoint", str(cp)], sessions) == 1
    assert "needs --key" in capsys.readouterr().err
    other = tmp_path / "other.pem"
    other.write_text(attestation.public_pem(attestation.signing_key("o" * 40).public_key()))
    assert admin.run(["verify-audit", "--checkpoint", str(cp), "--key", str(other)], sessions) == 1
    assert "checkpoint not verified" in capsys.readouterr().err
