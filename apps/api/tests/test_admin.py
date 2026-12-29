from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from packsentinel_api import admin
from packsentinel_core.apikeys import hash_key
from packsentinel_core.db import ApiKey, AuditLog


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
