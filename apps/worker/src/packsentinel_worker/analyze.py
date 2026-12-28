"""Static analysis: unpack a stored artifact, run the ruleset, score it, save the result.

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
from packsentinel_rules import ENGINE_VERSION, Ruleset, load_package, score_findings
from packsentinel_rules import Finding as RuleFinding
from packsentinel_worker.archive import UnsafeArchiveError, safe_extract_tgz
from packsentinel_worker.storage import ArtifactStore

ANALYZER_VERSION = f"static-{ENGINE_VERSION}"

# A tarball that tries path traversal, links or a decompression bomb has no innocent use
# on npm, where the CLI builds archives. It is enough on its own to block the version.
UNSAFE_ARCHIVE_RULE = "static.unsafe_archive"
UNSAFE_ARCHIVE_WEIGHT = 70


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


def _run_rules(data: bytes, ruleset: Ruleset) -> tuple[list[RuleFinding], bool]:
    with tempfile.TemporaryDirectory(prefix="ps-analyze-") as scratch:
        root = Path(scratch) / "pkg"
        try:
            safe_extract_tgz(io.BytesIO(data), root)
        except UnsafeArchiveError as exc:
            finding = RuleFinding(
                UNSAFE_ARCHIVE_RULE,
                Severity.CRITICAL,
                UNSAFE_ARCHIVE_WEIGHT,
                f"Tarball refused by the safe extractor: {exc.reason}",
                evidence=str(exc)[:200] or None,
            )
            return [finding], False
        pkg = load_package(root)
        return ruleset.run(pkg), bool(pkg.skipped)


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
        findings, truncated = _run_rules(store.get(version.artifact_key), ruleset)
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
    analysis.truncated = truncated
    analysis.status = AnalysisStatus.DONE
    analysis.finished_at = datetime.now(UTC)
    session.commit()
    return analysis
