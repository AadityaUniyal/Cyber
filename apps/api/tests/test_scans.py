import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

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
    Package,
    PackageVersion,
    Scan,
)
from packsentinel_core.domain import Severity, SignalFamily, Verdict
from packsentinel_rules import ANALYZER_VERSION

URL = "/api/v1/scans"


def pkg(name: str, version: str, **extra: Any) -> dict[str, Any]:
    return {"name": name, "version": version, **extra}


def finish(
    db_path: Path,
    name: str,
    version: str,
    *,
    score: int | None = None,
    status: AnalysisStatus = AnalysisStatus.DONE,
    integrity: str | None = None,
    published_at: datetime | None = None,
    ingest: IngestStatus = IngestStatus.FETCHED,
) -> None:
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        row = session.scalars(
            select(PackageVersion)
            .join(Package)
            .where(Package.name == name, PackageVersion.version == version)
        ).one()
        row.ingest_status = ingest
        row.integrity = integrity
        row.published_at = published_at
        if ingest is IngestStatus.FETCHED:
            analysis = Analysis(
                package_version=row,
                analyzer_version=ANALYZER_VERSION,
                ruleset_hash=current_ruleset_hash(),
                status=status,
                score=score,
                verdict=Verdict.BLOCK if (score or 0) >= 70 else Verdict.ALLOW,
            )
            if score and score >= 40:
                analysis.findings = [
                    Finding(
                        rule_id="static.install_script_network",
                        family=SignalFamily.STATIC,
                        severity=Severity.HIGH,
                        weight=40,
                        confidence=0.9,
                        message="install script downloads code",
                    ),
                    Finding(
                        rule_id="meta.established_package",
                        family=SignalFamily.META,
                        severity=Severity.INFO,
                        weight=-15,
                        confidence=1.0,
                        message="established package",
                    ),
                ]
            session.add(analysis)
        session.commit()


def test_new_scan_creates_versions_and_queues_ingest(
    client: TestClient, dispatcher: InMemoryDispatcher
) -> None:
    body = {"packages": [pkg("left-pad", "1.3.0"), pkg("@types/node", "22.10.0", dev=True)]}
    response = client.post(URL, json=body)
    assert response.status_code == 201
    scan = response.json()
    assert scan["verdict"] == "pending"
    assert scan["counts"]["pending"] == 2
    assert sorted(dispatcher.ingested) == ["npm:@types/node@22.10.0", "npm:left-pad@1.3.0"]
    assert client.get(f"{URL}/{scan['id']}").json()["id"] == scan["id"]


def test_finished_analyses_decide_the_scan(
    client: TestClient, db_path: Path, dispatcher: InMemoryDispatcher
) -> None:
    client.post(URL, json={"packages": [pkg("good", "1.0.0"), pkg("evil", "2.0.0")]})
    finish(db_path, "good", "1.0.0", score=5)
    finish(db_path, "evil", "2.0.0", score=85)
    dispatcher.ingested.clear()

    scan = client.post(URL, json={"packages": [pkg("good", "1.0.0"), pkg("evil", "2.0.0")]}).json()
    assert dispatcher.ingested == []  # both already analyzed by the current ruleset
    assert scan["verdict"] == "block"
    evil, good = scan["items"]
    assert (evil["name"], evil["verdict"], evil["score"]) == ("evil", "block", 85)
    # Only risk-adding findings are surfaced, never dampeners.
    assert [f["rule_id"] for f in evil["findings"]] == ["static.install_script_network"]
    assert (good["verdict"], good["findings"]) == ("allow", [])


def test_policy_travels_with_the_scan(client: TestClient, db_path: Path) -> None:
    client.post(URL, json={"packages": [pkg("mid", "1.0.0")]})
    finish(db_path, "mid", "1.0.0", score=45)
    strict = {"block_threshold": 45, "warn_threshold": 10}
    blocked = client.post(URL, json={"packages": [pkg("mid", "1.0.0")], "policy": strict}).json()
    default = client.post(URL, json={"packages": [pkg("mid", "1.0.0")]}).json()
    assert (blocked["verdict"], default["verdict"]) == ("block", "warn")
    assert blocked["policy"]["block_threshold"] == 45


def test_final_read_applies_on_timeout(client: TestClient) -> None:
    scan = client.post(URL, json={"packages": [pkg("slow", "1.0.0")]}).json()
    final = client.get(f"{URL}/{scan['id']}", params={"final": "true"}).json()
    assert final["verdict"] == "error"
    assert final["items"][0]["reason"] == "analysis did not finish in time"


def test_failed_ingest_is_an_error(client: TestClient, db_path: Path) -> None:
    scan = client.post(URL, json={"packages": [pkg("gone", "1.0.0")]}).json()
    finish(db_path, "gone", "1.0.0", ingest=IngestStatus.ERROR)
    assert client.get(f"{URL}/{scan['id']}").json()["verdict"] == "error"


def test_integrity_mismatch_blocks(client: TestClient, db_path: Path) -> None:
    body = {"packages": [pkg("swapped", "1.0.0", integrity="sha512-LOCKED")]}
    scan = client.post(URL, json=body).json()
    finish(db_path, "swapped", "1.0.0", score=0, integrity="sha512-REGISTRY")
    item = client.get(f"{URL}/{scan['id']}").json()["items"][0]
    assert item["verdict"] == "block"
    assert "integrity" in item["reason"]


def test_cooldown_uses_publish_time(client: TestClient, db_path: Path) -> None:
    scan = client.post(
        URL, json={"packages": [pkg("fresh", "1.0.0")], "policy": {"min_release_age_hours": 48}}
    ).json()
    finish(db_path, "fresh", "1.0.0", score=0, published_at=datetime.now(UTC) - timedelta(hours=2))
    item = client.get(f"{URL}/{scan['id']}").json()["items"][0]
    assert item["verdict"] == "warn"
    assert "policy waits 48h" in item["reason"]


def test_unverifiable_entries_are_reported(client: TestClient) -> None:
    body = {
        "packages": [],
        "unverifiable": [{"name": "internal", "spec": "git+ssh://x", "reason": "not a registry"}],
        "policy": {"on_unverifiable": "block"},
    }
    scan = client.post(URL, json=body).json()
    assert scan["verdict"] == "block"
    assert scan["items"][0] == {
        "name": "internal",
        "version": None,
        "dev": False,
        "verdict": "block",
        "reason": "cannot be checked: git+ssh://x (not a registry)",
        "score": None,
        "findings": [],
        "introduced_by": [],
        "path": [],
        "sha512": None,
        "advisories": [],
    }


def test_duplicate_entries_merge_and_production_wins(client: TestClient, db_path: Path) -> None:
    body = {"packages": [pkg("dup", "1.0.0", dev=True), pkg("dup", "1.0.0")]}
    scan = client.post(URL, json=body).json()
    assert len(scan["items"]) == 1
    assert scan["items"][0]["dev"] is False
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        assert len(session.scalars(select(Scan)).one().items) == 1


def test_blast_radius_is_stored_and_merged(client: TestClient) -> None:
    body = {
        "packages": [
            pkg("qs", "6.0.0", introduced_by=["express"], path=["express", "body-parser", "qs"]),
            pkg("qs", "6.0.0", introduced_by=["request"], path=["request", "qs"]),
            pkg("left-pad", "1.3.0"),
        ]
    }
    created = client.post(URL, json=body).json()
    items = {i["name"]: i for i in client.get(f"{URL}/{created['id']}").json()["items"]}
    assert items["qs"]["introduced_by"] == ["express", "request"]
    assert items["qs"]["path"] == ["request", "qs"]
    assert items["left-pad"]["introduced_by"] == []
    too_deep = {"packages": [pkg("x", "1.0.0", path=["a"] * 101)]}
    assert client.post(URL, json=too_deep).status_code == 422


def test_empty_scan_passes(client: TestClient) -> None:
    assert client.post(URL, json={"packages": []}).json()["verdict"] == "allow"


def test_bad_input_is_rejected(client: TestClient) -> None:
    assert client.post(URL, json={"packages": [pkg("../x", "1.0.0")]}).status_code == 422
    assert client.post(URL, json={"packages": [pkg("x", "latest")]}).status_code == 422
    assert client.post(URL, json={"packages": [], "policy": {"nope": 1}}).status_code == 422
    too_many = {"packages": [pkg("x", f"1.0.{i}") for i in range(5001)]}
    assert client.post(URL, json=too_many).status_code == 422


def test_unknown_scan_is_404(client: TestClient) -> None:
    missing = "00000000-0000-0000-0000-000000000000"
    assert client.get(f"{URL}/{missing}").status_code == 404


def test_queued_sandbox_run_keeps_the_item_pending(client: TestClient, db_path: Path) -> None:
    scan = client.post(URL, json={"packages": [pkg("hooked", "1.0.0")]}).json()
    finish(db_path, "hooked", "1.0.0", score=15)
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        session.scalars(select(Analysis)).one().dynamic_status = "queued"
        session.commit()
    assert client.get(f"{URL}/{scan['id']}").json()["verdict"] == "pending"
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        session.scalars(select(Analysis)).one().dynamic_status = "done"
        session.commit()
    assert client.get(f"{URL}/{scan['id']}").json()["verdict"] == "allow"


def test_scan_history_is_newest_first_with_current_verdicts(
    client: TestClient, db_path: Path
) -> None:
    first = client.post(URL, json={"packages": [pkg("good", "1.0.0")]}).json()
    second = client.post(URL, json={"packages": [pkg("evil", "2.0.0")], "repository": "acme/app"})
    finish(db_path, "good", "1.0.0", score=5)
    finish(db_path, "evil", "2.0.0", score=85)
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    with Session(engine) as session:  # SQLite timestamps have one-second resolution
        older = session.get_one(Scan, uuid.UUID(first["id"]))
        older.created_at = older.created_at - timedelta(minutes=5)
        session.commit()
    engine.dispose()

    history = client.get(URL, params={"limit": 10}).json()
    assert [h["id"] for h in history] == [second.json()["id"], first["id"]]
    assert [h["verdict"] for h in history] == ["block", "allow"]
    assert history[0]["repository"] == "acme/app"
    assert history[0]["counts"]["block"] == 1
    assert "items" not in history[0]
    assert client.get(URL, params={"limit": 51}).status_code == 422
