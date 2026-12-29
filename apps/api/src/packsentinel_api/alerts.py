"""Alerts: versions your organization's scans included that were later confirmed malicious."""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import select

from packsentinel_api.auth import ScanReader
from packsentinel_api.deps import SessionDep
from packsentinel_core.db import Advisory, Package, PackageVersion, Scan, ScanItem

router = APIRouter(prefix="/api/v1", tags=["alerts"])


class AlertOut(BaseModel):
    advisory: str
    summary: str | None
    name: str
    version: str
    first_seen_at: datetime
    repositories: list[str]  # repositories whose scans included this version
    last_scan_id: uuid.UUID


@router.get("/alerts", response_model=list[AlertOut])
async def list_alerts(
    session: SessionDep,
    principal: ScanReader,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AlertOut]:
    """Newest first. Scope: the caller's organization (anonymous: scans without one)."""
    owner = Scan.org_id.is_(None) if principal.org_id is None else Scan.org_id == principal.org_id
    query = (
        select(
            Advisory,
            Package.name,
            PackageVersion.version,
            Scan.id,
            Scan.repository,
            Scan.created_at,
        )
        .join(PackageVersion, Advisory.package_version_id == PackageVersion.id)
        .join(Package, PackageVersion.package_id == Package.id)
        .join(ScanItem, ScanItem.package_version_id == PackageVersion.id)
        .join(Scan, ScanItem.scan_id == Scan.id)
        .where(owner)
        .order_by(Advisory.first_seen_at.desc(), Scan.created_at.desc())
    )
    alerts: dict[uuid.UUID, AlertOut] = {}
    for advisory, name, version, scan_id, repository, _ in (await session.execute(query)).all():
        alert = alerts.get(advisory.id)
        if alert is None:
            if len(alerts) >= limit:
                continue
            alert = alerts[advisory.id] = AlertOut(
                advisory=advisory.advisory_id,
                summary=advisory.summary,
                name=name,
                version=version,
                first_seen_at=advisory.first_seen_at,
                repositories=[],
                last_scan_id=scan_id,
            )
        if repository and repository not in alert.repositories:
            alert.repositories.append(repository)
    return list(alerts.values())
