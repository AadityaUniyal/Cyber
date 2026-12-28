import base64
import io
import json
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from packsentinel_core.config import Settings
from packsentinel_core.db import Analysis, AnalysisStatus, Base, Finding, Package, PackageVersion
from packsentinel_core.domain import Ecosystem, Severity, SignalFamily, Verdict
from packsentinel_core.packages import PackageRef
from packsentinel_worker.dynamic import needs_dynamic, run_dynamic
from packsentinel_worker.sandbox.runner import SandboxResult, SandboxUnavailable
from packsentinel_worker.storage import InMemoryArtifactStore, artifact_key

KEY = artifact_key(Ecosystem.NPM, "a" * 128)


@pytest.fixture
def session() -> Iterator[Session]:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s


@pytest.fixture
def store() -> InMemoryArtifactStore:
    s = InMemoryArtifactStore()
    s.put(KEY, io.BytesIO(b"tarball"), 7)
    return s


def analysis_row(
    session: Session, *, score: int = 15, install_script: bool = True, name: str = "demo"
) -> Analysis:
    version = PackageVersion(
        package=Package(ecosystem=Ecosystem.NPM, name=name),
        version="1.0.1",
        artifact_key=KEY,
        has_install_script=install_script,
    )
    analysis = Analysis(
        package_version=version,
        analyzer_version="engine-test",
        ruleset_hash="h",
        status=AnalysisStatus.DONE,
        score=score,
        verdict=Verdict.ALLOW,
        dynamic_status="queued",
        findings=[
            Finding(
                rule_id="static.install_script",
                family=SignalFamily.STATIC,
                severity=Severity.MEDIUM,
                weight=15,
                confidence=1.0,
                message="postinstall",
            )
        ],
    )
    session.add(analysis)
    session.commit()
    return analysis


class FakeRunner:
    def __init__(self, result: SandboxResult | None = None, error: Exception | None = None):
        self.result, self.error, self.refs = result, error, []  # type: ignore[var-annotated]

    def run(self, ref: PackageRef, tarball: bytes) -> SandboxResult:
        self.refs.append((str(ref), tarball))
        if self.error:
            raise self.error
        assert self.result is not None
        return self.result


def exfil_result() -> SandboxResult:
    tokens = {"AWS_ACCESS_KEY_ID": "AKIA" + "Z" * 16}
    payload = json.dumps(tokens).encode()
    events = json.dumps({"kind": "tcp", "port": 443, "data": base64.b64encode(payload).decode()})
    return SandboxResult("done", "runsc", False, tokens, trace="", events=events)


def test_exfiltration_raises_the_score_to_block(
    session: Session, store: InMemoryArtifactStore
) -> None:
    analysis = analysis_row(session)
    runner = FakeRunner(exfil_result())
    run_dynamic(analysis.id, session=session, store=store, runner=runner)
    assert runner.refs == [("npm:demo@1.0.1", b"tarball")]
    assert analysis.dynamic_status == "done" and analysis.dynamic_runtime == "runsc"
    assert {f.rule_id for f in analysis.findings} == {
        "static.install_script", "dyn.honeytoken_exfil", "dyn.network_egress"
    }  # fmt: skip
    assert analysis.verdict is Verdict.BLOCK and (analysis.score or 0) >= 70


def test_rerun_replaces_dynamic_findings_and_done_is_idempotent(
    session: Session, store: InMemoryArtifactStore
) -> None:
    analysis = analysis_row(session)
    run_dynamic(analysis.id, session=session, store=store, runner=FakeRunner(exfil_result()))
    analysis.dynamic_status = "queued"
    quiet = SandboxResult("done", "runsc", False, {"NPM_TOKEN": "npm_x"})
    run_dynamic(analysis.id, session=session, store=store, runner=FakeRunner(quiet))
    assert {f.rule_id for f in analysis.findings} == {"static.install_script"}
    assert analysis.verdict is Verdict.ALLOW
    untouched = FakeRunner(exfil_result())
    run_dynamic(analysis.id, session=session, store=store, runner=untouched)
    assert untouched.refs == []


def test_unavailable_sandbox_keeps_the_static_verdict(
    session: Session, store: InMemoryArtifactStore
) -> None:
    analysis = analysis_row(session)
    error = SandboxUnavailable("runtime_unavailable", "runsc is not installed")
    run_dynamic(analysis.id, session=session, store=store, runner=FakeRunner(error=error))
    assert analysis.dynamic_status == "unavailable"
    assert "runsc" in (analysis.dynamic_detail or "")
    assert (analysis.score, analysis.verdict) == (15, Verdict.ALLOW)


def test_failed_run_is_an_error_not_clean(session: Session, store: InMemoryArtifactStore) -> None:
    analysis = analysis_row(session)
    failed = SandboxResult("timeout", "runsc", False, {}, detail="sandbox hit its time limit")
    run_dynamic(analysis.id, session=session, store=store, runner=FakeRunner(failed))
    assert analysis.dynamic_status == "error"
    assert analysis.dynamic_detail == "timeout: sandbox hit its time limit"


def test_weak_runtime_is_recorded(session: Session, store: InMemoryArtifactStore) -> None:
    analysis = analysis_row(session)
    weak = SandboxResult("done", "runc", True, {})
    run_dynamic(analysis.id, session=session, store=store, runner=FakeRunner(weak))
    assert analysis.dynamic_runtime == "runc"
    assert "demo fixtures only" in (analysis.dynamic_detail or "")


def test_dynamic_is_policy_driven(session: Session) -> None:
    on = Settings(_env_file=None, sandbox_enabled=True)  # type: ignore[call-arg]
    off = Settings(_env_file=None)  # type: ignore[call-arg]
    with_script = analysis_row(session, install_script=True, score=5)
    assert needs_dynamic(with_script, on) and not needs_dynamic(with_script, off)
    quiet = analysis_row(session, install_script=False, score=5, name="quiet")
    assert not needs_dynamic(quiet, on)
    risky = analysis_row(session, install_script=False, score=45, name="risky")
    assert needs_dynamic(risky, on)
