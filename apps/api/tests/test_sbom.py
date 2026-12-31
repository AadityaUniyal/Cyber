import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from packsentinel_api.sbom import purl
from packsentinel_core.db import Advisory, Package, PackageVersion

from .test_scans import URL, finish, pkg

DIGEST = "ab" * 64


def test_purl_encodes_scopes() -> None:
    assert purl("left-pad", "1.3.0") == "pkg:npm/left-pad@1.3.0"
    assert purl("@babel/core", "7.0.0-beta.1") == "pkg:npm/%40babel/core@7.0.0-beta.1"


def test_scan_exports_as_cyclonedx(client: TestClient, db_path: Path) -> None:
    body = {
        "repository": "acme/shop",
        "commit_sha": "abc1234",
        "packages": [
            pkg("@acme/evil", "1.0.0", path=["express", "@acme/evil"]),
            pkg("jest", "29.0.0", dev=True),
        ],
        "unverifiable": [{"name": "internal", "spec": "git+ssh://x", "reason": "not a registry"}],
    }
    scan = client.post(URL, json=body).json()
    finish(db_path, "@acme/evil", "1.0.0", score=90)
    with Session(create_engine(f"sqlite:///{db_path.as_posix()}")) as session:
        row = session.scalars(
            select(PackageVersion).join(Package).where(Package.name == "@acme/evil")
        ).one()
        row.sha512 = DIGEST
        session.add(Advisory(package_version=row, advisory_id="MAL-2026-1"))
        session.commit()

    response = client.get(f"{URL}/{scan['id']}/sbom")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    bom = response.json()
    assert (bom["bomFormat"], bom["specVersion"]) == ("CycloneDX", "1.6")
    assert bom["serialNumber"] == f"urn:uuid:{scan['id']}"
    assert bom["metadata"]["component"] == {
        "type": "application",
        "name": "acme/shop",
        "version": "abc1234",
    }
    components = {c["name"]: c for c in bom["components"]}
    assert set(components) == {"@acme/evil", "jest"}  # unverifiable entries have no purl
    evil = components["@acme/evil"]
    assert evil["purl"] == "pkg:npm/%40acme/evil@1.0.0"
    assert evil["hashes"] == [{"alg": "SHA-512", "content": DIGEST}]
    props = {p["name"]: p["value"] for p in evil["properties"]}
    assert props["packsentinel:verdict"] == "block"
    assert props["packsentinel:install_chain"] == "express > @acme/evil"
    assert components["jest"]["scope"] == "excluded"
    assert "hashes" not in components["jest"]
    assert bom["vulnerabilities"] == [
        {
            "id": "MAL-2026-1",
            "source": {"name": "OSV", "url": "https://osv.dev/vulnerability/MAL-2026-1"},
            "description": "Known malicious package version.",
            "affects": [{"ref": "pkg:npm/%40acme/evil@1.0.0"}],
        }
    ]


def test_sbom_of_an_unknown_scan_is_404(client: TestClient) -> None:
    assert client.get(f"{URL}/{uuid.uuid4()}/sbom").status_code == 404
