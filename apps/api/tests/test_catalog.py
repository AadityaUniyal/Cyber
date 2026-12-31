from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from packsentinel_api.packages import current_ruleset_hash
from packsentinel_core.db import Analysis, AnalysisStatus, Package, PackageVersion
from packsentinel_core.domain import Ecosystem, Verdict
from packsentinel_rules import ANALYZER_VERSION


def test_rules_lists_every_family(client: TestClient) -> None:
    body = client.get("/api/v1/rules").json()
    assert body["ruleset_hash"] == current_ruleset_hash()
    assert body["analyzer_version"] == ANALYZER_VERSION
    families = {r["family"] for r in body["rules"]}
    assert families >= {"static", "meta", "diff"}
    established = next(r for r in body["rules"] if r["id"] == "meta.established_package")
    assert established["weight"] < 0
    assert established["attack"] == []
    exfil = next(r for r in body["rules"] if r["id"] == "dyn.honeytoken_exfil")
    assert [t["id"] for t in exfil["attack"]] == ["T1552.001", "T1041"]
    assert exfil["attack"][1] == {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "url": "https://attack.mitre.org/techniques/T1041/",
    }


def add_analysis(
    session: Session, name: str, finished: datetime, *, ruleset_hash: str | None = None,
    status: AnalysisStatus = AnalysisStatus.DONE,
) -> None:  # fmt: skip
    version = PackageVersion(package=Package(ecosystem=Ecosystem.NPM, name=name), version="1.0.0")
    session.add(
        Analysis(
            package_version=version,
            analyzer_version=ANALYZER_VERSION,
            ruleset_hash=ruleset_hash or current_ruleset_hash(),
            status=status,
            score=10,
            verdict=Verdict.ALLOW,
            finished_at=finished,
        )
    )


def test_recent_analyses_newest_first_current_ruleset_only(
    client: TestClient, db_path: Path
) -> None:
    now = datetime(2026, 12, 1, tzinfo=UTC)
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        add_analysis(session, "older", now - timedelta(hours=1))
        add_analysis(session, "newer", now)
        add_analysis(session, "stale-rules", now, ruleset_hash="old")
        add_analysis(session, "failed", now, status=AnalysisStatus.ERROR)
        session.commit()
    body = client.get("/api/v1/analyses?limit=10").json()
    assert [a["name"] for a in body] == ["newer", "older"]
    assert body[0]["verdict"] == "allow"
    assert client.get("/api/v1/analyses?limit=1").json()[0]["name"] == "newer"
    assert client.get("/api/v1/analyses?limit=0").status_code == 422
