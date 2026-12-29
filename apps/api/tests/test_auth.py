from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from packsentinel_api.deps import InMemoryDispatcher
from packsentinel_api.main import create_app
from packsentinel_api.ratelimit import InMemoryLimiter
from packsentinel_core.apikeys import generate_key
from packsentinel_core.config import Settings
from packsentinel_core.db import ApiKey, AuditLog, Organization

SCAN = {"packages": [{"name": "left-pad", "version": "1.3.0"}]}


def make_key(
    db_path: Path, org: str, scopes: list[str], *, revoked: bool = False, expired: bool = False
) -> str:
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    with Session(engine) as session:
        organization = session.scalars(select(Organization).where(Organization.name == org)).first()
        if organization is None:
            organization = Organization(name=org)
            session.add(organization)
            session.flush()
        new = generate_key()
        now = datetime.now(UTC)
        session.add(
            ApiKey(
                org_id=organization.id,
                name="test",
                prefix=new.prefix,
                key_hash=new.key_hash,
                scopes=scopes,
                revoked_at=now if revoked else None,
                expires_at=now - timedelta(days=1) if expired else None,
            )
        )
        session.commit()
    engine.dispose()
    return new.key


def bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def auth_client(db_path: Path) -> Iterator[TestClient]:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        database_url=SecretStr(f"sqlite+aiosqlite:///{db_path.as_posix()}"),
        auth_required=True,
    )
    app = create_app(settings, dispatcher=InMemoryDispatcher(), limiter=InMemoryLimiter())
    with TestClient(app) as client:
        yield client


def test_health_needs_no_key(auth_client: TestClient) -> None:
    assert auth_client.get("/healthz").status_code == 200


@pytest.mark.parametrize(
    "headers", [{}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer not-a-key"}]
)
def test_missing_or_malformed_key_is_401(auth_client: TestClient, headers: dict[str, str]) -> None:
    response = auth_client.get("/api/v1/rules", headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_unknown_revoked_and_expired_keys_are_401(auth_client: TestClient, db_path: Path) -> None:
    unknown = generate_key().key
    revoked = make_key(db_path, "acme", ["package:read"], revoked=True)
    expired = make_key(db_path, "acme", ["package:read"], expired=True)
    for key in (unknown, revoked, expired):
        assert auth_client.get("/api/v1/rules", headers=bearer(key)).status_code == 401


def test_scopes_are_enforced(auth_client: TestClient, db_path: Path) -> None:
    reader = make_key(db_path, "acme", ["package:read"])
    assert auth_client.get("/api/v1/rules", headers=bearer(reader)).status_code == 200
    denied = auth_client.post("/api/v1/scans", json=SCAN, headers=bearer(reader))
    assert denied.status_code == 403
    analyze = "/api/v1/packages/npm/left-pad/1.3.0/analyze"
    assert auth_client.post(analyze, headers=bearer(reader)).status_code == 403
    admin = make_key(db_path, "acme", ["admin"])
    assert auth_client.post("/api/v1/scans", json=SCAN, headers=bearer(admin)).status_code == 201


def test_scan_history_is_private_to_its_organization(
    auth_client: TestClient, db_path: Path
) -> None:
    acme = make_key(db_path, "acme", ["scan:write", "scan:read"])
    other = make_key(db_path, "other", ["scan:read"])
    reader = make_key(db_path, "acme", ["package:read"])
    scan_id = auth_client.post("/api/v1/scans", json=SCAN, headers=bearer(acme)).json()["id"]
    assert [s["id"] for s in auth_client.get("/api/v1/scans", headers=bearer(acme)).json()] == [
        scan_id
    ]
    assert auth_client.get("/api/v1/scans", headers=bearer(other)).json() == []
    assert auth_client.get("/api/v1/scans", headers=bearer(reader)).status_code == 403


def test_scans_are_private_to_their_organization(auth_client: TestClient, db_path: Path) -> None:
    acme = make_key(db_path, "acme", ["scan:write", "scan:read"])
    other = make_key(db_path, "other", ["scan:read"])
    scan_id = auth_client.post("/api/v1/scans", json=SCAN, headers=bearer(acme)).json()["id"]
    assert auth_client.get(f"/api/v1/scans/{scan_id}", headers=bearer(acme)).status_code == 200
    assert auth_client.get(f"/api/v1/scans/{scan_id}", headers=bearer(other)).status_code == 404


def test_writes_are_audited_and_last_use_recorded(auth_client: TestClient, db_path: Path) -> None:
    key = make_key(db_path, "acme", ["scan:write"])
    scan_id = auth_client.post("/api/v1/scans", json=SCAN, headers=bearer(key)).json()["id"]
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    with Session(engine) as session:
        (entry,) = session.scalars(select(AuditLog)).all()
        row = session.scalars(select(ApiKey)).one()
    engine.dispose()
    assert (entry.action, entry.target, entry.actor) == ("scan.create", scan_id, f"key:{key[:12]}")
    assert entry.org_id == row.org_id
    assert row.last_used_at is not None


def test_without_auth_required_anonymous_works_but_bad_keys_do_not(client: TestClient) -> None:
    assert client.get("/api/v1/rules").status_code == 200
    bad = client.get("/api/v1/rules", headers=bearer(generate_key().key))
    assert bad.status_code == 401


def limited_client(db_path: Path, limit: int) -> TestClient:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        database_url=SecretStr(f"sqlite+aiosqlite:///{db_path.as_posix()}"),
        rate_limit_per_minute=limit,
    )
    return TestClient(
        create_app(settings, dispatcher=InMemoryDispatcher(), limiter=InMemoryLimiter())
    )


def test_rate_limit_per_key_with_headers(db_path: Path) -> None:
    first = make_key(db_path, "acme", ["package:read"])
    second = make_key(db_path, "acme", ["package:read"])
    with limited_client(db_path, 2) as client:
        ok = client.get("/api/v1/rules", headers=bearer(first))
        assert ok.headers["ratelimit-limit"] == "2"
        assert ok.headers["ratelimit-remaining"] == "1"
        assert client.get("/api/v1/rules", headers=bearer(first)).status_code == 200
        over = client.get("/api/v1/rules", headers=bearer(first))
        assert over.status_code == 429
        assert int(over.headers["retry-after"]) >= 1
        # Another key has its own budget.
        assert client.get("/api/v1/rules", headers=bearer(second)).status_code == 200


def test_rate_limit_zero_disables(db_path: Path) -> None:
    with limited_client(db_path, 0) as client:
        responses = [client.get("/api/v1/rules") for _ in range(5)]
    assert all(r.status_code == 200 for r in responses)
    assert "ratelimit-limit" not in responses[0].headers


def test_alerts_are_private_and_need_scan_read(
    auth_client: TestClient, db_path: Path, flag_advisory: Callable[[str, str, str], None]
) -> None:
    acme = make_key(db_path, "acme", ["scan:write", "scan:read"])
    other = make_key(db_path, "other", ["scan:read"])
    reader = make_key(db_path, "acme", ["package:read"])
    auth_client.post("/api/v1/scans", json=SCAN, headers=bearer(acme))
    flag_advisory("left-pad", "1.3.0", "MAL-2026-1")
    assert len(auth_client.get("/api/v1/alerts", headers=bearer(acme)).json()) == 1
    assert auth_client.get("/api/v1/alerts", headers=bearer(other)).json() == []
    assert auth_client.get("/api/v1/alerts", headers=bearer(reader)).status_code == 403
