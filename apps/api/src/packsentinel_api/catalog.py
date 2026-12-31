"""Rule catalog and recent analyses: read-only data for the dashboard."""

from datetime import datetime
from functools import lru_cache
from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from packsentinel_api.auth import PackageReader
from packsentinel_api.deps import SessionDep
from packsentinel_api.packages import current_ruleset_hash
from packsentinel_core.db import Analysis, AnalysisStatus, PackageVersion
from packsentinel_core.domain import Ecosystem, Severity, SignalFamily, Verdict
from packsentinel_rules import ANALYZER_VERSION, load_ruleset
from packsentinel_rules.attack import techniques_for
from packsentinel_rules.catalog import rule_catalog

router = APIRouter(prefix="/api/v1", tags=["catalog"])


class TechniqueOut(BaseModel):
    id: str
    name: str
    tactic: str
    url: str


class RuleOut(BaseModel):
    id: str
    family: SignalFamily
    severity: Severity
    weight: int
    description: str
    attack: list[TechniqueOut]


class RulesetOut(BaseModel):
    analyzer_version: str
    ruleset_hash: str
    rules: list[RuleOut]


@lru_cache
def _ruleset_out() -> RulesetOut:
    ruleset = load_ruleset()
    return RulesetOut(
        analyzer_version=ANALYZER_VERSION,
        ruleset_hash=ruleset.hash,
        rules=[
            RuleOut(
                id=r.id,
                family=r.family,
                severity=r.severity,
                weight=r.weight,
                description=r.description,
                attack=[
                    TechniqueOut(id=t.id, name=t.name, tactic=t.tactic, url=t.url)
                    for t in techniques_for(r.id)
                ],
            )
            for r in rule_catalog(ruleset)
        ],
    )


@router.get("/rules", response_model=RulesetOut)
async def list_rules(_: PackageReader) -> RulesetOut:
    """Every rule the current analyzer can report, with weights and explanations."""
    return _ruleset_out()


class RecentAnalysisOut(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str
    verdict: Verdict | None
    score: int | None
    finished_at: datetime | None


@router.get("/analyses", response_model=list[RecentAnalysisOut])
async def recent_analyses(
    session: SessionDep, _: PackageReader, limit: Annotated[int, Query(ge=1, le=100)] = 20
) -> list[RecentAnalysisOut]:
    """Most recently finished analyses made by the current analyzer and ruleset."""
    query = (
        select(Analysis)
        .where(
            Analysis.status == AnalysisStatus.DONE,
            Analysis.analyzer_version == ANALYZER_VERSION,
            Analysis.ruleset_hash == current_ruleset_hash(),
        )
        .order_by(Analysis.finished_at.desc())
        .limit(limit)
        .options(selectinload(Analysis.package_version).selectinload(PackageVersion.package))
    )
    rows = (await session.scalars(query)).all()
    return [
        RecentAnalysisOut(
            ecosystem=a.package_version.package.ecosystem,
            name=a.package_version.package.name,
            version=a.package_version.version,
            verdict=a.verdict,
            score=a.score,
            finished_at=a.finished_at,
        )
        for a in rows
    ]
