"""Alerts from OSV: look up every version we have seen in OSV's malicious-package data
(``MAL-`` advisories) and record new matches. A match blocks the version in every later
gate decision and shows up in the organizations' alert lists, so a package that passed
the heuristics but was later confirmed malicious is caught on the next CI run.
"""

import logging
from collections.abc import Iterator, Sequence
from datetime import datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from packsentinel_core.db import Advisory, AuditLog, IngestStatus, PackageVersion

log = logging.getLogger(__name__)

OSV_API = "https://api.osv.dev/v1"
BATCH_SIZE = 500  # OSV accepts up to 1,000 queries per batch
MALICIOUS_PREFIX = "MAL-"


def _batches(items: Sequence[PackageVersion], size: int) -> Iterator[Sequence[PackageVersion]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def query_malicious(client: httpx.Client, versions: Sequence[PackageVersion]) -> list[list[str]]:
    """MAL- advisory IDs for each version, in order."""
    queries = [
        {"package": {"ecosystem": "npm", "name": v.package.name}, "version": v.version}
        for v in versions
    ]
    response = client.post(f"{OSV_API}/querybatch", json={"queries": queries})
    response.raise_for_status()
    results = response.json().get("results") or []
    if len(results) != len(versions):
        raise ValueError(f"OSV returned {len(results)} results for {len(versions)} queries")
    return [
        sorted(
            v["id"]
            for v in r.get("vulns") or []
            if isinstance(v.get("id"), str) and v["id"].startswith(MALICIOUS_PREFIX)
        )
        for r in results
    ]


def _details(client: httpx.Client, advisory_id: str) -> dict[str, Any]:
    try:
        response = client.get(f"{OSV_API}/vulns/{advisory_id}")
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        return data
    except (httpx.HTTPError, ValueError):
        return {}  # the ID alone is enough to block; details are for display


def _published(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def check_versions(session: Session, client: httpx.Client, batch_size: int = BATCH_SIZE) -> int:
    """Record new MAL- advisories for every fetched version. Returns how many are new."""
    versions = list(
        session.scalars(
            select(PackageVersion)
            .where(PackageVersion.ingest_status == IngestStatus.FETCHED)
            .options(selectinload(PackageVersion.package))
            .order_by(PackageVersion.id)
        )
    )
    known = {(a.package_version_id, a.advisory_id) for a in session.scalars(select(Advisory))}
    new = 0
    for batch in _batches(versions, batch_size):
        for version, ids in zip(batch, query_malicious(client, batch), strict=True):
            for advisory_id in ids:
                if (version.id, advisory_id) in known:
                    continue
                details = _details(client, advisory_id)
                session.add(
                    Advisory(
                        package_version_id=version.id,
                        advisory_id=advisory_id,
                        summary=str(details.get("summary") or "")[:300] or None,
                        published_at=_published(details.get("published")),
                    )
                )
                target = f"npm:{version.package.name}@{version.version}"
                session.add(
                    AuditLog(
                        actor="system",
                        action="advisory.malicious",
                        target=target,
                        details={"advisory": advisory_id},
                    )
                )
                log.warning("OSV marks %s as malicious (%s)", target, advisory_id)
                known.add((version.id, advisory_id))
                new += 1
        session.commit()
    return new
