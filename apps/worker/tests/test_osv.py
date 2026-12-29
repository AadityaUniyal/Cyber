import json
from collections.abc import Iterator

import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from packsentinel_core.db import (
    Advisory,
    AuditLog,
    Base,
    IngestStatus,
    Package,
    PackageVersion,
)
from packsentinel_core.domain import Ecosystem
from packsentinel_worker.osv import check_versions


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        for name, status in (
            ("good", IngestStatus.FETCHED),
            ("evil", IngestStatus.FETCHED),
            ("unfetched", IngestStatus.PENDING),
        ):
            package = Package(ecosystem=Ecosystem.NPM, name=name)
            s.add(PackageVersion(package=package, version="1.0.0", ingest_status=status))
        s.commit()
        yield s


def osv(requests: list[str]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(f"{request.method} {request.url.path}")
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            results = [
                {"vulns": [{"id": "MAL-2026-7"}, {"id": "GHSA-xxxx"}]}
                if q["package"]["name"] == "evil"
                else {}
                for q in queries
            ]
            return httpx.Response(200, json={"results": results})
        if request.url.path == "/v1/vulns/MAL-2026-7":
            return httpx.Response(
                200,
                json={
                    "summary": "Malicious code in evil (npm)",
                    "published": "2026-12-01T00:00:00Z",
                },
            )
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_new_malicious_advisories_are_recorded_once(session: Session) -> None:
    requests: list[str] = []
    assert check_versions(session, osv(requests), batch_size=1) == 1
    (advisory,) = session.scalars(select(Advisory)).all()
    assert advisory.advisory_id == "MAL-2026-7"
    assert advisory.summary == "Malicious code in evil (npm)"
    assert advisory.package_version.package.name == "evil"
    (entry,) = session.scalars(select(AuditLog)).all()
    assert (entry.action, entry.target) == ("advisory.malicious", "npm:evil@1.0.0")
    # Only fetched versions are queried, in batches of one here.
    assert requests.count("POST /v1/querybatch") == 2
    assert check_versions(session, osv([])) == 0  # idempotent


def test_mismatched_osv_response_is_an_error(session: Session) -> None:
    client = httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"results": []}))
    )
    with pytest.raises(ValueError, match="results"):
        check_versions(session, client)
