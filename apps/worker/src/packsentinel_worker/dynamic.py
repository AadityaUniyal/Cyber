"""Dynamic analysis: run a version in the sandbox and fold the behaviour into its score.

Step 3 of the pipeline (docs/06-workflows.md). Dynamic analysis is expensive, so it is
policy-driven (docs/05-architecture.md): it runs only when the version has an install
script or its static score already reaches the warn threshold.

A sandbox that could not run, or a run that failed, is recorded as such and never as a
clean result (ADR 0004). The static verdict stands in that case.
"""

import uuid
from typing import Protocol

from sqlalchemy.orm import Session

from packsentinel_core.config import Settings
from packsentinel_core.db import Analysis, AnalysisStatus, Finding
from packsentinel_core.domain import DEFAULT_WARN_THRESHOLD, SignalFamily, family_of
from packsentinel_core.packages import PackageRef
from packsentinel_rules import Finding as RuleFinding
from packsentinel_rules import score_findings
from packsentinel_rules.dynamic import add_sinkhole_events, evaluate_dynamic, parse_strace
from packsentinel_worker.sandbox.runner import SandboxResult, SandboxUnavailable
from packsentinel_worker.storage import ArtifactStore

QUEUED, DONE, ERROR, UNAVAILABLE = "queued", "done", "error", "unavailable"


class Runner(Protocol):
    def run(self, ref: PackageRef, tarball: bytes) -> SandboxResult: ...


def needs_dynamic(analysis: Analysis, settings: Settings) -> bool:
    if not settings.sandbox_enabled or analysis.status is not AnalysisStatus.DONE:
        return False
    version = analysis.package_version
    risky = analysis.score is not None and analysis.score >= DEFAULT_WARN_THRESHOLD
    return bool(version.has_install_script) or risky


def _to_rule_finding(row: Finding) -> RuleFinding:
    return RuleFinding(
        row.rule_id,
        row.severity,
        row.weight,
        row.message,
        confidence=row.confidence,
        file_path=row.file_path,
        line=row.line,
        evidence=row.evidence,
    )


def _finish(analysis: Analysis, status: str, detail: str | None, runtime: str | None) -> None:
    analysis.dynamic_status = status
    analysis.dynamic_detail = detail[:200] if detail else None
    analysis.dynamic_runtime = runtime


def run_dynamic(
    analysis_id: uuid.UUID, *, session: Session, store: ArtifactStore, runner: Runner
) -> Analysis:
    analysis = session.get(Analysis, analysis_id)
    if analysis is None:
        raise LookupError(str(analysis_id))
    if analysis.dynamic_status == DONE:
        return analysis  # re-delivered task: nothing to do
    version = analysis.package_version
    if version.artifact_key is None:
        _finish(analysis, ERROR, "no stored artifact", None)
        session.commit()
        return analysis
    ref = PackageRef(version.package.ecosystem, version.package.name, version.version)

    try:
        result = runner.run(ref, store.get(version.artifact_key))
    except SandboxUnavailable as exc:
        _finish(analysis, UNAVAILABLE, str(exc), None)
        session.commit()
        return analysis

    if result.status != "done":
        _finish(analysis, ERROR, f"{result.status}: {result.detail}".strip(": "), result.runtime)
        session.commit()
        return analysis

    trace = add_sinkhole_events(parse_strace(result.trace), result.events)
    dynamic = evaluate_dynamic(trace, result.honeytokens)
    kept = [f for f in analysis.findings if family_of(f.rule_id) is not SignalFamily.DYNAMIC]
    analysis.findings = kept + [
        Finding(
            rule_id=f.rule_id,
            family=f.family,
            severity=f.severity,
            weight=f.weight,
            confidence=f.confidence,
            message=f.message,
            evidence=f.evidence,
        )
        for f in dynamic
    ]
    score = score_findings(_to_rule_finding(f) for f in analysis.findings)
    analysis.score, analysis.verdict = score.value, score.verdict
    detail = "weak runtime (runc): demo fixtures only" if result.weak_runtime else None
    if result.trace_truncated:
        detail = ((detail + "; ") if detail else "") + "trace truncated"
    _finish(analysis, DONE, detail, result.runtime)
    session.commit()
    return analysis
