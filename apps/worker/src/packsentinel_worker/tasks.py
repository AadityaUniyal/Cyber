"""Celery tasks. They only wire dependencies; the logic lives in plain, testable modules."""

import uuid
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

import httpx
from sqlalchemy.orm import Session, sessionmaker

from packsentinel_core.config import get_settings
from packsentinel_core.db import IngestStatus
from packsentinel_core.db.session import make_session_factory
from packsentinel_core.packages import PackageRef
from packsentinel_rules import Ruleset, load_ruleset
from packsentinel_worker.analyze import NotAnalyzableError, analyze_package_version
from packsentinel_worker.celery_app import QUEUE_ANALYZE, QUEUE_DYNAMIC, celery_app
from packsentinel_worker.dynamic import QUEUED, needs_dynamic, run_dynamic
from packsentinel_worker.ingest import RetryableIngestError, ingest_package_version
from packsentinel_worker.npm_registry import NpmRegistry
from packsentinel_worker.osv import check_versions
from packsentinel_worker.sandbox.runner import SandboxRunner
from packsentinel_worker.storage import ArtifactStore, S3ArtifactStore


@dataclass(frozen=True)
class WorkerDeps:
    sessions: sessionmaker[Session]
    registry: NpmRegistry
    store: ArtifactStore
    ruleset: Ruleset
    dev_registry: NpmRegistry | None = None
    dev_scope: str = ""

    def registry_for(self, ref: PackageRef) -> NpmRegistry:
        """The demo scope comes from the local demo registry, everything else from npm."""
        if self.dev_registry and ref.name.startswith(f"{self.dev_scope}/"):
            return self.dev_registry
        return self.registry


@lru_cache
def get_deps() -> WorkerDeps:
    settings = get_settings()
    client = httpx.Client(timeout=httpx.Timeout(30.0, connect=10.0), follow_redirects=False)
    dev_registry = None
    if settings.dev_registry_url:
        dev_registry = NpmRegistry(
            client=client, base_url=settings.dev_registry_url, insecure_dev=True
        )
    return WorkerDeps(
        sessions=make_session_factory(settings),
        registry=NpmRegistry(client=client, allowed_hosts=settings.allowed_registry_hosts),
        store=S3ArtifactStore.from_settings(settings),
        ruleset=load_ruleset(),
        dev_registry=dev_registry,
        dev_scope=settings.dev_registry_scope,
    )


@celery_app.task(name="packsentinel.ping")  # type: ignore[untyped-decorator]
def ping() -> str:
    return "pong"


@celery_app.task(name="packsentinel.ingest", bind=True, max_retries=3)  # type: ignore[untyped-decorator]
def ingest(self: Any, ref_text: str, fetch_previous: bool = True) -> dict[str, Any]:
    """Fetch, verify and store a version and the release before it, then queue analysis."""
    ref = PackageRef.parse(ref_text)
    deps = get_deps()
    with deps.sessions() as session:
        try:
            version = ingest_package_version(
                ref,
                session=session,
                registry=deps.registry_for(ref),
                store=deps.store,
                final_attempt=self.request.retries >= self.max_retries,
            )
        except RetryableIngestError as exc:
            raise self.retry(exc=exc, countdown=5 * 2**self.request.retries) from exc
        status, error, previous = (
            version.ingest_status,
            version.ingest_error,
            version.previous_version,
        )
        # An archive the extractor refused is still stored: analysis turns it into a finding.
        analyzable = version.artifact_key is not None
        version_id = str(version.id)

    # The diff rules compare with the previous release, so fetch it first, in this task:
    # queuing it separately would race the analysis. One level only, no recursion. If it
    # cannot be fetched, the analysis simply runs without a baseline.
    if fetch_previous and status is IngestStatus.FETCHED and previous:
        prev_ref = PackageRef(ref.ecosystem, ref.name, previous)
        with deps.sessions() as session:
            ingest_package_version(
                prev_ref, session=session, registry=deps.registry_for(prev_ref), store=deps.store
            )

    if fetch_previous and analyzable:
        analyze.apply_async(args=[version_id], queue=QUEUE_ANALYZE)

    return {"ref": str(ref), "status": status.value, "error": error, "previous_version": previous}


@celery_app.task(name="packsentinel.analyze")  # type: ignore[untyped-decorator]
def analyze(version_id: str) -> dict[str, Any]:
    """Run every rule family over a stored version and save the scored result."""
    deps = get_deps()
    with deps.sessions() as session:
        try:
            result = analyze_package_version(
                uuid.UUID(version_id), session=session, store=deps.store, ruleset=deps.ruleset
            )
        except NotAnalyzableError:
            return {"version_id": version_id, "status": "not_analyzable"}
        dynamic_queued = False
        if result.dynamic_status is None and needs_dynamic(result, get_settings()):
            result.dynamic_status = QUEUED
            session.commit()
            dynamic.apply_async(args=[str(result.id)], queue=QUEUE_DYNAMIC)
            dynamic_queued = True
        return {
            "dynamic_queued": dynamic_queued,
            "version_id": version_id,
            "status": result.status.value,
            "score": result.score,
            "verdict": result.verdict.value if result.verdict else None,
            "findings": len(result.findings),
        }


@lru_cache
def get_sandbox_runner() -> SandboxRunner:
    return SandboxRunner(get_settings())


@celery_app.task(  # type: ignore[untyped-decorator]
    name="packsentinel.dynamic",
    # Sandbox timeout plus container start-up and teardown.
    time_limit=get_settings().sandbox_timeout_seconds + 120,
    soft_time_limit=get_settings().sandbox_timeout_seconds + 90,
)
def dynamic(analysis_id: str) -> dict[str, Any]:
    """Run a version in the sandbox (sandbox host only) and re-score its analysis."""
    deps = get_deps()
    with deps.sessions() as session:
        analysis = run_dynamic(
            uuid.UUID(analysis_id), session=session, store=deps.store, runner=get_sandbox_runner()
        )
        return {
            "analysis_id": analysis_id,
            "dynamic_status": analysis.dynamic_status,
            "score": analysis.score,
            "verdict": analysis.verdict.value if analysis.verdict else None,
        }


@celery_app.task(name="packsentinel.osv_check")  # type: ignore[untyped-decorator]
def osv_check() -> dict[str, Any]:
    """Look up every fetched version in OSV's malicious-package data (beat schedule)."""
    deps = get_deps()
    timeout = httpx.Timeout(60.0, connect=10.0)
    with (
        httpx.Client(timeout=timeout, follow_redirects=False) as client,
        deps.sessions() as session,
    ):
        return {"new_advisories": check_versions(session, client)}
