"""Analysis: unpack a stored artifact (and the previous release), run every rule family,
score the findings and save the result.

Step 2 of the pipeline (docs/06-workflows.md, W2). Idempotent like ingestion: one Analysis
row per (version, analyzer version, ruleset hash). A finished analysis is returned as is;
a half-finished one (worker crashed, task re-delivered) is cleared and redone.
"""

import io
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from packsentinel_core.db import Analysis, AnalysisStatus, Finding, PackageVersion
from packsentinel_core.domain import Severity, Verdict
from packsentinel_rules import (
    ANALYZER_VERSION,
    PackageContents,
    Ruleset,
    Snapshot,
    VersionFacts,
    evaluate,
    load_package,
    score_findings,
    snapshot,
)
from packsentinel_rules import Finding as RuleFinding
from packsentinel_rules.analysis import UNSAFE_ARCHIVE_RULE, UNSAFE_ARCHIVE_WEIGHT
from packsentinel_rules.diff_rules import summarize_diff
from packsentinel_worker.archive import UnsafeArchiveError, safe_extract_tgz
from packsentinel_worker.storage import ArtifactStore


class NotAnalyzableError(Exception):
    """The version has no stored artifact (never fetched, or the fetch failed early)."""


def _get_or_create_analysis(
    session: Session, version: PackageVersion, ruleset: Ruleset
) -> Analysis:
    query = select(Analysis).where(
        Analysis.package_version_id == version.id,
        Analysis.analyzer_version == ANALYZER_VERSION,
        Analysis.ruleset_hash == ruleset.hash,
    )
    if found := session.scalars(query).first():
        return found
    try:
        with session.begin_nested():
            analysis = Analysis(
                package_version=version,
                analyzer_version=ANALYZER_VERSION,
                ruleset_hash=ruleset.hash,
            )
            session.add(analysis)
        return analysis
    except IntegrityError:
        return session.scalars(query).one()


def unpack(data: bytes) -> tuple[PackageContents | None, RuleFinding | None]:
    """Contents of a tarball, or the finding that explains why it was refused."""
    with tempfile.TemporaryDirectory(prefix="ps-analyze-") as scratch:
        root = Path(scratch) / "pkg"
        try:
            extracted = safe_extract_tgz(io.BytesIO(data), root)
        except UnsafeArchiveError as exc:
            return None, RuleFinding(
                UNSAFE_ARCHIVE_RULE,
                Severity.CRITICAL,
                UNSAFE_ARCHIVE_WEIGHT,
                f"Tarball refused by the safe extractor: {exc.reason}",
                evidence=str(exc)[:200] or None,
            )
        contents = load_package(root)
        contents.skipped += [f.path for f in extracted.skipped]  # too large to extract
        return contents, None


def _facts(row: PackageVersion) -> VersionFacts:
    return VersionFacts(
        name=row.package.name,
        version=row.version,
        published_at=row.published_at,
        package_created_at=row.package.first_published_at,
        maintainers=tuple(row.maintainers or ()),
        has_provenance=row.has_provenance,
        provenance_status=row.provenance_status,
        provenance_repo=row.provenance_repo,
        unpacked_bytes=row.unpacked_bytes,
    )


def _baseline(
    session: Session, version: PackageVersion, store: ArtifactStore, ruleset: Ruleset
) -> Snapshot | None:
    """Snapshot of the previous release, if it was fetched. Missing is not an error: the
    package may be new, or the previous fetch may have failed."""
    if not version.previous_version:
        return None
    row = session.scalars(
        select(PackageVersion).where(
            PackageVersion.package_id == version.package_id,
            PackageVersion.version == version.previous_version,
            PackageVersion.artifact_key.is_not(None),
        )
    ).first()
    if row is None or row.artifact_key is None:
        return None
    try:
        data = store.get(row.artifact_key)
    except Exception:  # a lost baseline only disables the diff rules
        return None
    return baseline_snapshot(_facts(row), data, ruleset)


def _run_rules(
    session: Session, version: PackageVersion, store: ArtifactStore, ruleset: Ruleset
) -> tuple[list[RuleFinding], Snapshot, Snapshot | None]:
    assert version.artifact_key is not None  # noqa: S101 - checked by the caller
    previous = _baseline(session, version, store, ruleset)
    return evaluate_tarball(_facts(version), store.get(version.artifact_key), previous, ruleset)


def evaluate_tarball(
    facts: VersionFacts, data: bytes, previous: Snapshot | None, ruleset: Ruleset
) -> tuple[list[RuleFinding], Snapshot, Snapshot | None]:
    """Every static, metadata and diff finding for one tarball. No database or storage:
    the evaluation harness (eval/) calls this too, so it measures the production path."""
    contents, refused = unpack(data)
    current = snapshot(facts, contents, ruleset)
    if refused:
        current.static.append(refused)
    return evaluate(current, previous), current, previous


def baseline_snapshot(facts: VersionFacts, data: bytes, ruleset: Ruleset) -> Snapshot:
    """Snapshot of a previous release, for the diff rules."""
    contents, _ = unpack(data)
    return snapshot(facts, contents, ruleset)


def analyze_package_version(
    version_id: uuid.UUID, *, session: Session, store: ArtifactStore, ruleset: Ruleset
) -> Analysis:
    version = session.get(PackageVersion, version_id)
    if version is None or not version.artifact_key:
        raise NotAnalyzableError(str(version_id))

    analysis = _get_or_create_analysis(session, version, ruleset)
    if analysis.status is AnalysisStatus.DONE:
        session.commit()
        return analysis

    analysis.findings.clear()  # leftovers from an interrupted run
    analysis.status = AnalysisStatus.RUNNING
    analysis.error = None
    session.commit()  # the row is now durable, so the error path below can update it
    try:
        findings, current, previous = _run_rules(session, version, store, ruleset)
    except Exception as exc:
        session.rollback()
        analysis.status = AnalysisStatus.ERROR
        analysis.verdict = Verdict.ERROR
        analysis.error = exc.__class__.__name__[:64]
        analysis.finished_at = datetime.now(UTC)
        session.commit()
        raise

    score = score_findings(findings)
    analysis.findings = [
        Finding(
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
        for f in findings
    ]
    analysis.score = score.value
    analysis.verdict = score.verdict
    analysis.truncated = bool(current.contents and current.contents.skipped)
    analysis.baseline_version = previous.facts.version if previous else None
    analysis.diff_summary = summarize_diff(current, previous)
    analysis.status = AnalysisStatus.DONE
    analysis.finished_at = datetime.now(UTC)
    session.commit()
    return analysis
