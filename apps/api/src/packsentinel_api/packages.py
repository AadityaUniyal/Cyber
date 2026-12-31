"""Package lookup and analysis requests (docs/09-api-design.md#packages).

Authentication and rate limiting arrive in M9 (threat model T8/T9). Until then the API is
only bound to 127.0.0.1 in the compose stack and must not be exposed publicly.
"""

from datetime import datetime
from functools import lru_cache
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Path, Response, status
from pydantic import BaseModel
from sqlalchemy import Select, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from packsentinel_api.advisories import AdvisoryOut, advisories_for
from packsentinel_api.auth import PackageReader, ScanWriter, audit
from packsentinel_api.deps import DispatcherDep, SessionDep
from packsentinel_core.db import Analysis, AnalysisStatus, IngestStatus, Package, PackageVersion
from packsentinel_core.domain import Ecosystem, Severity, SignalFamily, Verdict, family_of
from packsentinel_core.packages import InvalidPackageRef, PackageRef
from packsentinel_rules import ANALYZER_VERSION, load_ruleset, score_findings
from packsentinel_rules import Finding as RuleFinding

router = APIRouter(prefix="/api/v1", tags=["packages"])


class FindingOut(BaseModel):
    rule_id: str
    family: SignalFamily
    severity: Severity
    weight: int
    confidence: float
    message: str
    file_path: str | None
    line: int | None
    evidence: str | None


class ContributionOut(BaseModel):
    """How many points one rule added to (or, for a dampener, removed from) the score."""

    rule_id: str
    family: SignalFamily
    points: float


def breakdown(findings: list[FindingOut]) -> list[ContributionOut]:
    score = score_findings(
        RuleFinding(f.rule_id, f.severity, f.weight, f.message, confidence=f.confidence)
        for f in findings
    )
    return [
        ContributionOut(rule_id=rule_id, family=family_of(rule_id), points=round(p, 1))
        for rule_id, p in sorted(score.contributions.items(), key=lambda kv: -abs(kv[1]))
    ]


class AnalysisOut(BaseModel):
    status: AnalysisStatus
    score: int | None
    verdict: Verdict | None
    error: str | None
    analyzer_version: str
    ruleset_hash: str
    truncated: bool
    baseline_version: str | None  # release the diff rules compared against
    diff: dict[str, Any] | None  # before/after summary for the diff view
    # Sandbox run: null (not needed or sandbox disabled), queued, done, error, unavailable.
    dynamic_status: str | None
    dynamic_runtime: str | None
    dynamic_detail: str | None
    started_at: datetime
    finished_at: datetime | None
    findings: list[FindingOut]
    breakdown: list[ContributionOut]

    @classmethod
    def from_row(cls, row: Analysis) -> "AnalysisOut":
        findings = [
            FindingOut(
                rule_id=f.rule_id,
                family=f.family,
                severity=f.severity,
                weight=f.weight,
                confidence=f.confidence,
                message=f.message,
                file_path=f.file_path,
                line=f.line,
                evidence=f.evidence,
            )
            for f in row.findings
        ]
        return cls(
            status=row.status,
            score=row.score,
            verdict=row.verdict,
            error=row.error,
            analyzer_version=row.analyzer_version,
            ruleset_hash=row.ruleset_hash,
            truncated=row.truncated,
            baseline_version=row.baseline_version,
            diff=row.diff_summary,
            dynamic_status=row.dynamic_status,
            dynamic_runtime=row.dynamic_runtime,
            dynamic_detail=row.dynamic_detail,
            started_at=row.started_at,
            finished_at=row.finished_at,
            findings=findings,
            breakdown=breakdown(findings),
        )


class PackageVersionOut(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str
    ingest_status: IngestStatus
    ingest_error: str | None
    integrity: str | None
    sha512: str | None
    size_bytes: int | None
    artifact_key: str | None
    published_at: datetime | None
    maintainers: list[str]
    has_provenance: bool | None
    provenance_status: str | None  # verified / invalid / unavailable; null: none to verify
    provenance_repo: str | None  # source repository named by the signing certificate
    has_install_script: bool | None
    previous_version: str | None
    file_count: int | None
    unpacked_bytes: int | None
    fetched_at: datetime | None
    # Produced by the current analyzer and ruleset; null until they have run on this version.
    # Results from older rulesets stay in the database but are not reported as the verdict.
    analysis: AnalysisOut | None
    # Published malicious-package advisories. Any entry means the gate blocks this version.
    advisories: list[AdvisoryOut] = []

    @classmethod
    def from_row(
        cls,
        row: PackageVersion,
        analysis: Analysis | None,
        advisories: list[AdvisoryOut] | None = None,
    ) -> "PackageVersionOut":
        return cls(
            ecosystem=row.package.ecosystem,
            name=row.package.name,
            version=row.version,
            ingest_status=row.ingest_status,
            ingest_error=row.ingest_error,
            integrity=row.integrity,
            sha512=row.sha512,
            size_bytes=row.size_bytes,
            artifact_key=row.artifact_key,
            published_at=row.published_at,
            maintainers=row.maintainers,
            has_provenance=row.has_provenance,
            provenance_status=row.provenance_status,
            provenance_repo=row.provenance_repo,
            has_install_script=row.has_install_script,
            previous_version=row.previous_version,
            file_count=row.file_count,
            unpacked_bytes=row.unpacked_bytes,
            fetched_at=row.fetched_at,
            analysis=AnalysisOut.from_row(analysis) if analysis else None,
            advisories=advisories or [],
        )


EcosystemPath = Annotated[Ecosystem, Path()]
# ``path`` converter: scoped names contain a slash once URL-decoded (@scope/name).
NamePath = Annotated[str, Path(max_length=214)]
VersionPath = Annotated[str, Path(max_length=256)]


def _ref(ecosystem: Ecosystem, name: str, version: str) -> PackageRef:
    try:
        return PackageRef(ecosystem, name, version)
    except InvalidPackageRef as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


def _version_query(ref: PackageRef) -> Select[PackageVersion]:
    return (
        select(PackageVersion)
        .join(Package)
        .where(
            Package.ecosystem == ref.ecosystem,
            Package.name == ref.name,
            PackageVersion.version == ref.version,
        )
        .options(selectinload(PackageVersion.package))
    )


@lru_cache
def current_ruleset_hash() -> str:
    """Same ruleset files as the workers ship, so the same hash (one image for both)."""
    return load_ruleset().hash


async def _current_analysis(session: AsyncSession, row: PackageVersion) -> Analysis | None:
    query = (
        select(Analysis)
        .where(
            Analysis.package_version_id == row.id,
            Analysis.analyzer_version == ANALYZER_VERSION,
            Analysis.ruleset_hash == current_ruleset_hash(),
        )
        .options(selectinload(Analysis.findings))
    )
    return (await session.scalars(query)).first()


async def _get_or_create(session: AsyncSession, ref: PackageRef) -> PackageVersion:
    if found := (await session.scalars(_version_query(ref))).first():
        return found
    pkg = (
        await session.scalars(
            select(Package).where(Package.ecosystem == ref.ecosystem, Package.name == ref.name)
        )
    ).first()
    try:
        async with session.begin_nested():
            if pkg is None:
                pkg = Package(ecosystem=ref.ecosystem, name=ref.name)
                session.add(pkg)
            session.add(PackageVersion(package=pkg, version=ref.version))
    except IntegrityError:
        pass  # created concurrently by another request
    await session.commit()
    return (await session.scalars(_version_query(ref))).one()


@router.get("/packages/{ecosystem}/{name:path}/{version}", response_model=PackageVersionOut)
async def get_package_version(
    ecosystem: EcosystemPath,
    name: NamePath,
    version: VersionPath,
    session: SessionDep,
    _: PackageReader,
) -> PackageVersionOut:
    ref = _ref(ecosystem, name, version)
    row = (await session.scalars(_version_query(ref))).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=f"{ref} has not been requested")
    found = (await advisories_for(session, [row.id])).get(row.id, [])
    return PackageVersionOut.from_row(
        row, await _current_analysis(session, row), [AdvisoryOut.from_row(a) for a in found]
    )


@router.post(
    "/packages/{ecosystem}/{name:path}/{version}/analyze",
    response_model=PackageVersionOut,
    status_code=status.HTTP_202_ACCEPTED,
    responses={200: {"description": "Already fetched and analyzed; nothing queued"}},
)
async def analyze_package_version(
    ecosystem: EcosystemPath,
    name: NamePath,
    version: VersionPath,
    response: Response,
    session: SessionDep,
    dispatcher: DispatcherDep,
    principal: ScanWriter,
) -> PackageVersionOut:
    ref = _ref(ecosystem, name, version)
    row = await _get_or_create(session, ref)
    analysis = await _current_analysis(session, row)
    if (
        row.ingest_status is IngestStatus.FETCHED
        and analysis is not None
        and analysis.status is not AnalysisStatus.ERROR
    ):
        response.status_code = status.HTTP_200_OK
    else:
        # Pending, a previous error, or not yet analyzed by the current ruleset. Ingestion is
        # idempotent: for a stored version it does no network work and queues the analysis.
        await dispatcher.enqueue_ingest(ref)
        audit(session, principal, "package.analyze", str(ref))
        await session.commit()
    return PackageVersionOut.from_row(row, analysis)
