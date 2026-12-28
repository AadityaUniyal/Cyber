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
from packsentinel_worker.celery_app import QUEUE_ANALYZE, QUEUE_FETCH, celery_app
from packsentinel_worker.ingest import RetryableIngestError, ingest_package_version
from packsentinel_worker.npm_registry import NpmRegistry
from packsentinel_worker.storage import ArtifactStore, S3ArtifactStore


@dataclass(frozen=True)
class WorkerDeps:
    sessions: sessionmaker[Session]
    registry: NpmRegistry
    store: ArtifactStore
    ruleset: Ruleset


@lru_cache
def get_deps() -> WorkerDeps:
    settings = get_settings()
    client = httpx.Client(timeout=httpx.Timeout(30.0, connect=10.0), follow_redirects=False)
    return WorkerDeps(
        sessions=make_session_factory(settings),
        registry=NpmRegistry(client=client, allowed_hosts=settings.allowed_registry_hosts),
        store=S3ArtifactStore.from_settings(settings),
        ruleset=load_ruleset(),
    )


@celery_app.task(name="packsentinel.ping")  # type: ignore[untyped-decorator]
def ping() -> str:
    return "pong"


@celery_app.task(name="packsentinel.ingest", bind=True, max_retries=3)  # type: ignore[untyped-decorator]
def ingest(self: Any, ref_text: str, fetch_previous: bool = True) -> dict[str, Any]:
    """Fetch, verify and store one package version; then queue its predecessor for diffing."""
    ref = PackageRef.parse(ref_text)
    deps = get_deps()
    with deps.sessions() as session:
        try:
            version = ingest_package_version(
                ref,
                session=session,
                registry=deps.registry,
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

    if fetch_previous and analyzable:
        analyze.apply_async(args=[version_id], queue=QUEUE_ANALYZE)

    # The diff analyzer (M4) needs the previous release too. One level only, no recursion.
    if fetch_previous and status is IngestStatus.FETCHED and previous:
        prev_ref = PackageRef(ref.ecosystem, ref.name, previous)
        ingest.apply_async(args=[str(prev_ref), False], queue=QUEUE_FETCH)

    return {"ref": str(ref), "status": status.value, "error": error, "previous_version": previous}


@celery_app.task(name="packsentinel.analyze")  # type: ignore[untyped-decorator]
def analyze(version_id: str) -> dict[str, Any]:
    """Run the static ruleset over a stored version and save the scored result."""
    deps = get_deps()
    with deps.sessions() as session:
        try:
            result = analyze_package_version(
                uuid.UUID(version_id), session=session, store=deps.store, ruleset=deps.ruleset
            )
        except NotAnalyzableError:
            return {"version_id": version_id, "status": "not_analyzable"}
        return {
            "version_id": version_id,
            "status": result.status.value,
            "score": result.score,
            "verdict": result.verdict.value if result.verdict else None,
            "findings": len(result.findings),
        }
