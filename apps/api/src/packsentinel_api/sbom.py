"""CycloneDX SBOM for a scan: what the lockfile installs, with PackSentinel's verdicts.

CycloneDX 1.6 (https://cyclonedx.org/docs/1.6/json/). Each component carries its package
URL, the SHA-512 of the tarball PackSentinel itself downloaded and verified (absent until
it has been fetched), and the gate verdict as ``packsentinel:*`` properties. Versions
named in a malicious-package advisory are listed under ``vulnerabilities``.

No ``dependencies`` section: the scan keeps each package's shortest install chain, not
every edge, and a partial graph would read as a complete one.
"""

import uuid
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from packsentinel_api.auth import ScanReader
from packsentinel_api.deps import SessionDep
from packsentinel_api.scans import ScanItemOut, ScanOut, _scan_out
from packsentinel_core import __version__

router = APIRouter(prefix="/api/v1", tags=["scans"])

SPEC_VERSION = "1.6"


def purl(name: str, version: str) -> str:
    # pkg:npm/%40scope/name@1.0.0 (purl spec: the scope's "@" is percent-encoded)
    namespace, _, short = name.rpartition("/")
    path = f"{quote(namespace, safe='')}/{quote(short, safe='')}" if namespace else quote(name)
    return f"pkg:npm/{path}@{quote(version, safe='')}"


def _component(item: ScanItemOut, version: str) -> dict[str, Any]:
    ref = purl(item.name, version)
    properties = [
        {"name": "packsentinel:verdict", "value": item.verdict.value},
        {"name": "packsentinel:reason", "value": item.reason},
    ]
    if item.score is not None:
        properties.append({"name": "packsentinel:score", "value": str(item.score)})
    if len(item.path) > 1:
        properties.append({"name": "packsentinel:install_chain", "value": " > ".join(item.path)})
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": ref,
        "name": item.name,
        "version": version,
        "purl": ref,
        "scope": "excluded" if item.dev else "required",
        "properties": properties,
    }
    if item.sha512:
        component["hashes"] = [{"alg": "SHA-512", "content": item.sha512}]
    return component


def scan_to_cyclonedx(scan: ScanOut) -> dict[str, Any]:
    packages = [(i, i.version) for i in scan.items if i.version is not None]
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{scan.id}",
        "version": 1,
        "metadata": {
            "timestamp": scan.created_at.isoformat(),
            "tools": {
                "components": [
                    {"type": "application", "name": "PackSentinel", "version": __version__}
                ]
            },
            "properties": [
                {"name": "packsentinel:scan_verdict", "value": scan.verdict.value},
                {
                    "name": "packsentinel:unverifiable",
                    "value": str(len(scan.items) - len(packages)),
                },
            ],
        },
        "components": [_component(i, version) for i, version in packages],
    }
    if scan.repository:
        bom["metadata"]["component"] = {"type": "application", "name": scan.repository}
        if scan.commit_sha:
            bom["metadata"]["component"]["version"] = scan.commit_sha
    vulnerabilities = [
        {
            "id": advisory,
            "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{advisory}"},
            "description": "Known malicious package version.",
            "affects": [{"ref": purl(i.name, version)}],
        }
        for i, version in packages
        for advisory in i.advisories
    ]
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities
    return bom


@router.get("/scans/{scan_id}/sbom", response_class=JSONResponse)
async def get_scan_sbom(
    scan_id: uuid.UUID, session: SessionDep, principal: ScanReader
) -> JSONResponse:
    """The scan as a CycloneDX 1.6 SBOM (JSON), with verdicts as component properties."""
    bom = scan_to_cyclonedx(await _scan_out(session, scan_id, principal, final=False))
    return JSONResponse(
        bom,
        media_type=f"application/vnd.cyclonedx+json; version={SPEC_VERSION}",
        headers={"Content-Disposition": f'attachment; filename="packsentinel-{scan_id}.cdx.json"'},
    )
