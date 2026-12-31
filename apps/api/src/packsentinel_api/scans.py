"""Lockfile scans for the CI gate (docs/09-api-design.md#scans).

A scan records which package versions a commit's lockfile installs and the policy the
caller wants applied. Gate decisions are computed when the scan is read, so polling the
same scan shows analyses as they finish. Projects and authentication arrive in M9; until
then a scan carries its policy inline.
"""

import uuid
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from packsentinel_api.advisories import advisories_for
from packsentinel_api.auth import Principal, ScanReader, ScanWriter, audit
from packsentinel_api.deps import DispatcherDep, SessionDep
from packsentinel_api.packages import current_ruleset_hash
from packsentinel_core.db import (
    Analysis,
    AnalysisStatus,
    IngestStatus,
    Package,
    PackageVersion,
    Scan,
    ScanItem,
)
from packsentinel_core.domain import Ecosystem, Severity
from packsentinel_core.packages import InvalidPackageRef, PackageRef
from packsentinel_core.policy import (
    GateVerdict,
    ItemFacts,
    Policy,
    evaluate_item,
    evaluate_unverifiable,
    overall,
)
from packsentinel_rules import ANALYZER_VERSION

router = APIRouter(prefix="/api/v1", tags=["scans"])

MAX_PACKAGES = 5000
MAX_UNVERIFIABLE = 1000
TOP_FINDINGS = 3
_CHUNK = 500  # keeps IN (...) lists well under every database's parameter limit


DependencyName = Annotated[str, Field(min_length=1, max_length=214)]


class LockedPackageIn(BaseModel):
    name: str = Field(min_length=1, max_length=214)
    version: str = Field(min_length=1, max_length=256)
    integrity: str | None = Field(default=None, max_length=400)
    dev: bool = False
    # Blast radius from the lockfile graph: direct dependencies that pull this package in,
    # and the shortest chain (direct dependency first, this package last).
    introduced_by: list[DependencyName] = Field(default_factory=list, max_length=500)
    path: list[DependencyName] = Field(default_factory=list, max_length=100)


class UnverifiableIn(BaseModel):
    name: str = Field(min_length=1, max_length=214)
    spec: str = Field(max_length=200)
    reason: str = Field(max_length=200)


class ScanIn(BaseModel):
    source: Literal["cli", "github-action"] = "cli"
    repository: str | None = Field(default=None, max_length=200)
    commit_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{7,64}$")
    policy: Policy = Field(default_factory=Policy)
    packages: list[LockedPackageIn] = Field(max_length=MAX_PACKAGES)
    unverifiable: list[UnverifiableIn] = Field(default_factory=list, max_length=MAX_UNVERIFIABLE)

    @model_validator(mode="after")
    def _valid_refs(self) -> "ScanIn":
        for p in self.packages:
            try:
                PackageRef(Ecosystem.NPM, p.name, p.version)
            except InvalidPackageRef as exc:
                raise ValueError(str(exc)) from exc
        return self


class TopFinding(BaseModel):
    rule_id: str
    severity: Severity
    message: str


class ScanItemOut(BaseModel):
    name: str
    version: str | None  # null for an unverifiable entry
    dev: bool
    verdict: GateVerdict
    reason: str
    score: int | None
    findings: list[TopFinding]
    introduced_by: list[str] = []
    path: list[str] = []
    sha512: str | None = None  # hex digest of the tarball PackSentinel downloaded and verified
    advisories: list[str] = []  # malicious-package advisories (OSV MAL-) for this version


class ScanOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    source: str
    repository: str | None
    commit_sha: str | None
    policy: Policy
    verdict: GateVerdict
    counts: dict[GateVerdict, int]
    items: list[ScanItemOut]  # worst first


def _chunks[T](items: Sequence[T]) -> Iterable[Sequence[T]]:
    for start in range(0, len(items), _CHUNK):
        yield items[start : start + _CHUNK]


async def _packages(session: AsyncSession, names: list[str]) -> dict[str, Package]:
    async def load() -> dict[str, Package]:
        out: dict[str, Package] = {}
        for chunk in _chunks(names):
            query = select(Package).where(
                Package.ecosystem == Ecosystem.NPM, Package.name.in_(chunk)
            )
            out.update((p.name, p) for p in await session.scalars(query))
        return out

    found = await load()
    missing = [n for n in names if n not in found]
    if missing:
        try:
            async with session.begin_nested():
                session.add_all(Package(ecosystem=Ecosystem.NPM, name=n) for n in missing)
        except IntegrityError:
            pass  # another request created some of them; read them back below
        await session.commit()
        found = await load()
    return found


async def _versions(
    session: AsyncSession, wanted: dict[tuple[str, str], LockedPackageIn]
) -> dict[tuple[str, str], PackageVersion]:
    packages = await _packages(session, sorted({name for name, _ in wanted}))
    by_id = {p.id: p.name for p in packages.values()}

    async def load() -> dict[tuple[str, str], PackageVersion]:
        out: dict[tuple[str, str], PackageVersion] = {}
        for chunk in _chunks(list(by_id)):
            query = select(PackageVersion).where(PackageVersion.package_id.in_(chunk))
            for row in await session.scalars(query):
                key = (by_id[row.package_id], row.version)
                if key in wanted:
                    out[key] = row
        return out

    found = await load()
    missing = [key for key in wanted if key not in found]
    if missing:
        try:
            async with session.begin_nested():
                session.add_all(
                    PackageVersion(package_id=packages[name].id, version=version)
                    for name, version in missing
                )
        except IntegrityError:
            pass
        await session.commit()
        found = await load()
    return found


async def _current_analyses(
    session: AsyncSession, version_ids: list[uuid.UUID], *, with_findings: bool = False
) -> dict[uuid.UUID, Analysis]:
    out: dict[uuid.UUID, Analysis] = {}
    for chunk in _chunks(version_ids):
        query = select(Analysis).where(
            Analysis.package_version_id.in_(chunk),
            Analysis.analyzer_version == ANALYZER_VERSION,
            Analysis.ruleset_hash == current_ruleset_hash(),
        )
        if with_findings:
            query = query.options(selectinload(Analysis.findings))
        for row in await session.scalars(query.order_by(Analysis.started_at)):
            out[row.package_version_id] = row  # the latest attempt wins
    return out


def _needs_ingest(row: PackageVersion, analysis: Analysis | None) -> bool:
    if analysis is None:
        return True
    return row.ingest_status is not IngestStatus.FETCHED or analysis.status is AnalysisStatus.ERROR


@router.post("/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def create_scan(
    body: ScanIn, session: SessionDep, dispatcher: DispatcherDep, principal: ScanWriter
) -> ScanOut:
    wanted: dict[tuple[str, str], LockedPackageIn] = {}
    for p in body.packages:
        key = (p.name, p.version)
        if key in wanted:  # a version used in production is never treated as dev-only
            seen = wanted[key]
            shorter = (
                seen.path if seen.path and (not p.path or len(seen.path) <= len(p.path)) else p.path
            )
            p = p.model_copy(
                update={
                    "dev": seen.dev and p.dev,
                    "introduced_by": sorted({*seen.introduced_by, *p.introduced_by}),
                    "path": shorter,
                }
            )
        wanted[key] = p

    rows = await _versions(session, wanted)
    analyses = await _current_analyses(session, [r.id for r in rows.values()])

    scan = Scan(
        org_id=principal.org_id,
        source=body.source,
        repository=body.repository,
        commit_sha=body.commit_sha,
        policy=body.policy.model_dump(mode="json"),
        unverifiable=[f"{u.name}\t{u.spec}\t{u.reason}" for u in body.unverifiable],
    )
    scan.items = [
        ScanItem(
            package_version_id=rows[key].id,
            integrity=p.integrity,
            dev=p.dev,
            introduced_by=p.introduced_by,
            dep_path=p.path,
        )
        for key, p in wanted.items()
    ]
    session.add(scan)
    await session.flush()
    audit(
        session,
        principal,
        "scan.create",
        str(scan.id),
        packages=len(scan.items),
        repository=body.repository,
    )
    await session.commit()

    for (name, version), row in rows.items():
        if _needs_ingest(row, analyses.get(row.id)):
            await dispatcher.enqueue_ingest(PackageRef(Ecosystem.NPM, name, version))
    return await _scan_out(session, scan.id, principal, final=False)


def _item_out(
    item: ScanItem,
    analysis: Analysis | None,
    policy: Policy,
    now: datetime,
    final: bool,
    advisories: tuple[str, ...] = (),
) -> ScanItemOut:
    pv = item.package_version
    # A queued sandbox run can still raise the score, so the item waits for it.
    done = (
        analysis is not None
        and analysis.status is AnalysisStatus.DONE
        and analysis.dynamic_status != "queued"
    )
    failed = pv.ingest_status is IngestStatus.ERROR or (
        analysis is not None and analysis.status is AnalysisStatus.ERROR
    )
    facts = ItemFacts(
        name=pv.package.name,
        version=pv.version,
        score=analysis.score if done and analysis else None,
        analysis_failed=failed,
        published_at=pv.published_at,
        locked_integrity=item.integrity,
        known_integrity=pv.integrity,
        advisories=advisories,
    )
    decision = evaluate_item(policy, facts, now, timed_out=final)
    top = []
    if analysis is not None and decision.verdict is not GateVerdict.ALLOW:
        top = [
            TopFinding(rule_id=f.rule_id, severity=f.severity, message=f.message)
            for f in analysis.findings
            if f.weight > 0
        ][:TOP_FINDINGS]
    return ScanItemOut(
        name=facts.name,
        version=facts.version,
        dev=item.dev,
        verdict=decision.verdict,
        reason=decision.reason,
        score=facts.score,
        findings=top,
        introduced_by=item.introduced_by,
        path=item.dep_path,
        sha512=pv.sha512,
        advisories=list(advisories),
    )


_ORDER = [GateVerdict.BLOCK, GateVerdict.ERROR, GateVerdict.WARN, GateVerdict.PENDING]


async def _scan_out(
    session: AsyncSession, scan_id: uuid.UUID, principal: Principal, *, final: bool
) -> ScanOut:
    query = (
        select(Scan)
        .where(Scan.id == scan_id)
        .options(
            selectinload(Scan.items)
            .selectinload(ScanItem.package_version)
            .selectinload(PackageVersion.package)
        )
        .execution_options(populate_existing=True)
    )
    scan = (await session.scalars(query)).first()
    # Another organization's scan is reported as missing, not forbidden: no existence leak.
    if scan is None or scan.org_id != principal.org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="scan not found")
    policy = Policy.model_validate(scan.policy)
    analyses = await _current_analyses(
        session, [i.package_version_id for i in scan.items], with_findings=True
    )
    known = await advisories_for(session, [i.package_version_id for i in scan.items])
    now = datetime.now(UTC)
    items = [
        _item_out(
            i,
            analyses.get(i.package_version_id),
            policy,
            now,
            final,
            tuple(a.advisory_id for a in known.get(i.package_version_id, [])),
        )
        for i in scan.items
    ]
    for entry in scan.unverifiable:
        name, spec, reason = [*entry.split("\t", 2), "", ""][:3]
        decision = evaluate_unverifiable(policy, f"{spec} ({reason})" if spec else reason)
        items.append(
            ScanItemOut(
                name=name,
                version=None,
                dev=False,
                verdict=decision.verdict,
                reason=decision.reason,
                score=None,
                findings=[],
            )
        )
    rank = {v: i for i, v in enumerate(_ORDER)}
    items.sort(key=lambda i: (rank.get(i.verdict, len(_ORDER)), i.name, i.version or ""))
    counts = {v: 0 for v in GateVerdict}
    for i in items:
        counts[i.verdict] += 1
    return ScanOut(
        id=scan.id,
        created_at=scan.created_at,
        source=scan.source,
        repository=scan.repository,
        commit_sha=scan.commit_sha,
        policy=policy,
        verdict=overall(i.verdict for i in items),
        counts=counts,
        items=items,
    )


class ScanSummaryOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    source: str
    repository: str | None
    commit_sha: str | None
    verdict: GateVerdict
    counts: dict[GateVerdict, int]


@router.get("/scans", response_model=list[ScanSummaryOut])
async def list_scans(
    session: SessionDep,
    principal: ScanReader,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> list[ScanSummaryOut]:
    """The caller's organization's scans, newest first, with verdicts as of now.

    Verdicts are computed on read (see ``_scan_out``), so each listed scan is evaluated;
    the small ``limit`` cap keeps that bounded.
    """
    owner = Scan.org_id.is_(None) if principal.org_id is None else Scan.org_id == principal.org_id
    ids = (
        await session.scalars(
            select(Scan.id).where(owner).order_by(Scan.created_at.desc()).limit(limit)
        )
    ).all()
    summaries = []
    for scan_id in ids:
        full = await _scan_out(session, scan_id, principal, final=False)
        summaries.append(ScanSummaryOut(**full.model_dump(exclude={"policy", "items"})))
    return summaries


@router.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(
    scan_id: uuid.UUID,
    session: SessionDep,
    principal: ScanReader,
    final: Annotated[
        bool,
        Query(description="Apply the policy's on_timeout to analyses that have not finished"),
    ] = False,
) -> ScanOut:
    return await _scan_out(session, scan_id, principal, final=final)
