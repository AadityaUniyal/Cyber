from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from packsentinel_api.deps import InMemoryDispatcher
from packsentinel_api.packages import current_ruleset_hash
from packsentinel_core.db import (
    Analysis,
    AnalysisStatus,
    Finding,
    IngestStatus,
    PackageVersion,
)
from packsentinel_core.domain import Severity, SignalFamily, Verdict
from packsentinel_rules import ANALYZER_VERSION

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


def mark_fetched(db_path: Path, *, analyzed: bool, ruleset_hash: str | None = None) -> None:
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        row = session.scalars(select(PackageVersion)).one()
        row.ingest_status = IngestStatus.FETCHED
        if analyzed:
            session.add(
                Analysis(
                    package_version=row,
                    analyzer_version=ANALYZER_VERSION,
                    ruleset_hash=ruleset_hash or current_ruleset_hash(),
                    status=AnalysisStatus.DONE,
                    score=25,
                    baseline_version="0.9.0",
                    diff_summary={"baseline_version": "0.9.0", "maintainers": {"added": ["m"]}},
                    verdict=Verdict.ALLOW,
                    findings=[
                        Finding(
                            rule_id="static.env_harvest",
                            family=SignalFamily.STATIC,
                            severity=Severity.HIGH,
                            weight=25,
                            confidence=1.0,
                            message="Serializes process.env",
                            file_path="index.js",
                            line=3,
                            evidence="JSON.stringify(process.env)",
                        )
                    ],
                )
            )
        session.commit()


def test_analyzed_versions_are_not_requeued(
    client: TestClient, dispatcher: InMemoryDispatcher, db_path: Path
) -> None:
    client.post(f"{BASE}/demo/1.0.0/analyze")
    mark_fetched(db_path, analyzed=True)
    response = client.post(f"{BASE}/demo/1.0.0/analyze")
    assert response.status_code == 200
    assert dispatcher.ingested == ["npm:demo@1.0.0"]  # only the first request queued work


def test_fetched_but_unanalyzed_versions_are_requeued(
    client: TestClient, dispatcher: InMemoryDispatcher, db_path: Path
) -> None:
    client.post(f"{BASE}/demo/1.0.0/analyze")
    mark_fetched(db_path, analyzed=False)
    assert client.post(f"{BASE}/demo/1.0.0/analyze").status_code == 202
    assert dispatcher.ingested == ["npm:demo@1.0.0", "npm:demo@1.0.0"]


def test_analysis_from_an_older_ruleset_is_not_the_verdict(
    client: TestClient, dispatcher: InMemoryDispatcher, db_path: Path
) -> None:
    client.post(f"{BASE}/demo/1.0.0/analyze")
    mark_fetched(db_path, analyzed=True, ruleset_hash="old")
    assert client.get(f"{BASE}/demo/1.0.0").json()["analysis"] is None
    assert client.post(f"{BASE}/demo/1.0.0/analyze").status_code == 202  # re-analysis queued
    assert len(dispatcher.ingested) == 2


def test_get_includes_current_analysis_and_findings(client: TestClient, db_path: Path) -> None:
    client.post(f"{BASE}/demo/1.0.0/analyze")
    assert client.get(f"{BASE}/demo/1.0.0").json()["analysis"] is None
    mark_fetched(db_path, analyzed=True)
    analysis = client.get(f"{BASE}/demo/1.0.0").json()["analysis"]
    assert (analysis["status"], analysis["score"], analysis["verdict"]) == ("done", 25, "allow")
    assert analysis["baseline_version"] == "0.9.0"
    assert analysis["diff"]["maintainers"] == {"added": ["m"]}
    assert analysis["breakdown"] == [
        {"rule_id": "static.env_harvest", "family": "static", "points": 25.0}
    ]
    [finding] = analysis["findings"]
    assert finding["rule_id"] == "static.env_harvest"
    assert (finding["file_path"], finding["line"]) == ("index.js", 3)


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
