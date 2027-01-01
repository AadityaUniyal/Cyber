"""Ingestion: fetch metadata, download and verify the tarball, store it, check it unpacks safely.

This is step 1 of the analysis pipeline (docs/06-workflows.md, W2). It is idempotent:
running it twice for the same version does no extra work and creates no duplicate rows,
which matters because Celery may deliver a task more than once (ADR 0003).
"""

import logging
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from packsentinel_core.db import IngestStatus, Package, PackageVersion
from packsentinel_core.packages import PackageRef
from packsentinel_worker.archive import UnsafeArchiveError, safe_extract_tgz
from packsentinel_worker.npm_registry import NpmRegistry, NpmVersionMetadata, RegistryError
from packsentinel_worker.provenance import ProvenanceResult, verify_provenance
from packsentinel_worker.storage import ArtifactStore, artifact_key

log = logging.getLogger(__name__)

# Registry failures that may succeed on retry; everything else is permanent.
RETRYABLE_REASONS = frozenset({"http_error"})


class RetryableIngestError(Exception):
    """Temporary failure (network, registry 5xx). The caller should retry later."""


def _get_or_create_package(session: Session, ref: PackageRef) -> Package:
    query = select(Package).where(Package.ecosystem == ref.ecosystem, Package.name == ref.name)
    if found := session.scalars(query).first():
        return found
    try:
        with session.begin_nested():  # savepoint: a concurrent insert must not abort the txn
            pkg = Package(ecosystem=ref.ecosystem, name=ref.name)
            session.add(pkg)
        return pkg
    except IntegrityError:
        return session.scalars(query).one()


def get_or_create_version(session: Session, ref: PackageRef) -> PackageVersion:
    pkg = _get_or_create_package(session, ref)
    query = select(PackageVersion).where(
        PackageVersion.package_id == pkg.id, PackageVersion.version == ref.version
    )
    if found := session.scalars(query).first():
        return found
    try:
        with session.begin_nested():
            version = PackageVersion(package=pkg, version=ref.version)
            session.add(version)
        return version
    except IntegrityError:
        return session.scalars(query).one()


Verify = Callable[[dict[str, Any], PackageRef, str], ProvenanceResult]


def _check_provenance(
    registry: NpmRegistry, meta: NpmVersionMetadata, ref: PackageRef, sha512: str, verify: Verify
) -> ProvenanceResult | None:
    """Verify the version's provenance bundle, if it has one. Never fails the ingest."""
    if not meta.has_provenance:
        return None
    try:
        attestations = registry.get_attestations(ref)
    except (RegistryError, httpx.TransportError) as exc:
        return ProvenanceResult("unavailable", detail=f"attestations: {str(exc)[:160]}")
    return verify(attestations, ref, sha512)


def _mark_error(version: PackageVersion, reason: str, detail: str) -> None:
    version.ingest_status = IngestStatus.ERROR
    version.ingest_error = reason[:64]
    version.ingest_detail = detail[:1000]


def ingest_package_version(
    ref: PackageRef,
    *,
    session: Session,
    registry: NpmRegistry,
    store: ArtifactStore,
    final_attempt: bool = True,
    verify: Verify = verify_provenance,
) -> PackageVersion:
    version = get_or_create_version(session, ref)
    if (
        version.ingest_status is IngestStatus.FETCHED
        and version.artifact_key
        and store.exists(version.artifact_key)
    ):
        session.commit()
        return version

    try:
        meta = registry.get_version(ref)
        if version.integrity and version.integrity != str(meta.integrity):
            # npm forbids re-publishing a version, so this means tampering somewhere (T7).
            raise RegistryError("integrity_changed", f"stored {version.integrity[:30]}…")

        downloaded = registry.download_tarball(meta)
        with downloaded.file:
            key = artifact_key(ref.ecosystem, downloaded.sha512_hex)
            # Store before unpacking: a hostile archive is evidence we want to keep.
            if not store.exists(key):
                store.put(key, downloaded.file, downloaded.size)
            version.integrity = str(meta.integrity)
            version.sha512 = downloaded.sha512_hex
            version.size_bytes = downloaded.size
            version.artifact_key = key

            downloaded.file.seek(0)
            with tempfile.TemporaryDirectory(prefix="ps-unpack-") as scratch:
                unpacked = safe_extract_tgz(downloaded.file, Path(scratch) / "pkg")

        version.package.first_published_at = meta.package_created_at
        version.tarball_url = meta.tarball_url
        version.published_at = meta.published_at
        version.maintainers = meta.maintainers
        version.has_provenance = meta.has_provenance
        checked = _check_provenance(registry, meta, ref, downloaded.sha512_hex, verify)
        version.provenance_status = checked.status if checked else None
        version.provenance_repo = (
            checked.source_repo[:300] if checked and checked.source_repo else None
        )
        version.provenance_detail = checked.detail[:300] if checked else None
        version.has_install_script = meta.has_install_script
        version.previous_version = meta.previous_version
        version.file_count = len(unpacked.files) + len(unpacked.skipped)
        version.unpacked_bytes = unpacked.total_bytes
        version.ingest_status = IngestStatus.FETCHED
        version.ingest_error = None
        version.ingest_detail = None
        version.fetched_at = datetime.now(UTC)
    except UnsafeArchiveError as exc:
        _mark_error(version, f"unsafe_archive.{exc.reason}", str(exc))
    except RegistryError as exc:
        if exc.reason in RETRYABLE_REASONS and not final_attempt:
            session.rollback()
            raise RetryableIngestError(str(exc)) from exc
        _mark_error(version, exc.reason, str(exc))
    except httpx.TransportError as exc:
        if not final_attempt:
            session.rollback()
            raise RetryableIngestError(exc.__class__.__name__) from exc
        _mark_error(version, "registry_unreachable", exc.__class__.__name__)
    except Exception as exc:
        # Anything unexpected (storage outage, a bug) must still end in a terminal state:
        # a version left pending makes every scan that includes it wait for its timeout.
        session.rollback()
        if not final_attempt:
            raise RetryableIngestError(exc.__class__.__name__) from exc
        log.exception("ingest of %s failed unexpectedly", ref)
        version = get_or_create_version(session, ref)
        _mark_error(version, "internal_error", exc.__class__.__name__)

    session.commit()
    return version
