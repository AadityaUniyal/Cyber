from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from packsentinel_api.deps import InMemoryDispatcher
from packsentinel_core.db import IngestStatus, PackageVersion

BASE = "/api/v1/packages/npm"


def test_unknown_version_is_404(client: TestClient) -> None:
    assert client.get(f"{BASE}/left-pad/1.3.0").status_code == 404


def test_analyze_creates_pending_row_and_enqueues(
    client: TestClient, dispatcher: InMemoryDispatcher
) -> None:
    response = client.post(f"{BASE}/left-pad/1.3.0/analyze")
    assert response.status_code == 202
    body = response.json()
    assert (body["name"], body["version"], body["ingest_status"]) == (
        "left-pad",
        "1.3.0",
        "pending",
    )
    assert dispatcher.ingested == ["npm:left-pad@1.3.0"]
    assert client.get(f"{BASE}/left-pad/1.3.0").json()["ingest_status"] == "pending"


def test_analyze_twice_reuses_the_row(client: TestClient) -> None:
    first = client.post(f"{BASE}/demo/1.0.0/analyze").json()
    second = client.post(f"{BASE}/demo/1.0.0/analyze").json()
    assert first["name"] == second["name"]


def test_fetched_versions_are_not_requeued(
    client: TestClient, dispatcher: InMemoryDispatcher, db_path: Path
) -> None:
    client.post(f"{BASE}/demo/1.0.0/analyze")
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        row = session.scalars(select(PackageVersion)).one()
        row.ingest_status = IngestStatus.FETCHED
        session.commit()
    response = client.post(f"{BASE}/demo/1.0.0/analyze")
    assert response.status_code == 200
    assert dispatcher.ingested == ["npm:demo@1.0.0"]  # only the first request queued work


@pytest.mark.parametrize("encoded", ["%40types%2Fnode", "@types/node"])
def test_scoped_names(client: TestClient, encoded: str) -> None:
    response = client.post(f"{BASE}/{encoded}/22.0.0/analyze")
    assert response.status_code == 202
    assert response.json()["name"] == "@types/node"


@pytest.mark.parametrize(
    "path",
    [
        f"{BASE}/..%2F..%2Fetc%2Fpasswd/1.0.0/analyze",
        f"{BASE}/left-pad/latest/analyze",
        f"{BASE}/left%20pad/1.0.0/analyze",
        f"{BASE}/{'a' * 300}/1.0.0/analyze",
    ],
)
def test_rejects_invalid_refs(
    client: TestClient, dispatcher: InMemoryDispatcher, path: str
) -> None:
    assert client.post(path).status_code == 422
    assert dispatcher.ingested == []


def test_unsupported_ecosystem(client: TestClient) -> None:
    assert client.post("/api/v1/packages/pypi/requests/2.0.0/analyze").status_code == 422
