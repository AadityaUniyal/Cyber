"""Global package data (docs/08-data-model.md). Shared by every organization."""

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from packsentinel_core.domain import Ecosystem, Severity, SignalFamily, Verdict

# Deterministic constraint names make Alembic migrations stable across databases.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def _str_enum(enum_cls: type[StrEnum]) -> Enum:
    # Store values as plain strings (not native PG enums): adding a value needs no migration.
    return Enum(
        enum_cls,
        native_enum=False,
        length=16,
        validate_strings=True,
        values_callable=lambda e: [m.value for m in e],
    )


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {  # noqa: RUF012 - SQLAlchemy reads this class attribute
        dict[str, Any]: JSON().with_variant(JSONB(), "postgresql"),
        list[str]: JSON().with_variant(JSONB(), "postgresql"),
        datetime: DateTime(timezone=True),
    }


class IngestStatus(StrEnum):
    PENDING = "pending"
    FETCHED = "fetched"
    ERROR = "error"


class Package(Base):
    __tablename__ = "package"
    __table_args__ = (UniqueConstraint("ecosystem", "name"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    ecosystem: Mapped[Ecosystem] = mapped_column(_str_enum(Ecosystem))
    name: Mapped[str] = mapped_column(String(214))
    first_published_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())

    versions: Mapped[list["PackageVersion"]] = relationship(back_populates="package")


class PackageVersion(Base):
    __tablename__ = "package_version"
    __table_args__ = (UniqueConstraint("package_id", "version"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    package_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("package.id", ondelete="CASCADE"))
    version: Mapped[str] = mapped_column(String(256))

    # Filled in by the fetcher. ``integrity`` is immutable once set: npm never lets a
    # version be re-published, so a different value later means tampering (T7).
    integrity: Mapped[str | None] = mapped_column(String(200))
    sha512: Mapped[str | None] = mapped_column(String(128), index=True)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    tarball_url: Mapped[str | None] = mapped_column(Text)
    artifact_key: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[datetime | None]
    maintainers: Mapped[list[str]] = mapped_column(default=list)
    has_provenance: Mapped[bool | None]
    # Result of verifying the provenance bundle (worker/provenance.py): verified, invalid
    # or unavailable; null when there was nothing to verify.
    provenance_status: Mapped[str | None] = mapped_column(String(16))
    provenance_repo: Mapped[str | None] = mapped_column(String(300))  # from the certificate
    provenance_detail: Mapped[str | None] = mapped_column(String(300))
    has_install_script: Mapped[bool | None]
    previous_version: Mapped[str | None] = mapped_column(String(256))
    file_count: Mapped[int | None]
    unpacked_bytes: Mapped[int | None] = mapped_column(BigInteger)

    ingest_status: Mapped[IngestStatus] = mapped_column(
        _str_enum(IngestStatus), default=IngestStatus.PENDING
    )
    ingest_error: Mapped[str | None] = mapped_column(String(64))  # stable reason code
    ingest_detail: Mapped[str | None] = mapped_column(Text)
    fetched_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())

    package: Mapped[Package] = relationship(back_populates="versions")
    analyses: Mapped[list["Analysis"]] = relationship(back_populates="package_version")


class AnalysisStatus(StrEnum):
    RUNNING = "running"
    DONE = "done"
    ERROR = "error"


class Analysis(Base):
    """One run of the analyzers over one version.

    A version is analyzed again only when the analyzer or the ruleset changes, so the
    (version, analyzer_version, ruleset_hash) triple is unique and re-running is idempotent.
    """

    __tablename__ = "analysis"
    __table_args__ = (UniqueConstraint("package_version_id", "analyzer_version", "ruleset_hash"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    package_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("package_version.id", ondelete="CASCADE"), index=True
    )
    analyzer_version: Mapped[str] = mapped_column(String(32))
    ruleset_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[AnalysisStatus] = mapped_column(
        _str_enum(AnalysisStatus), default=AnalysisStatus.RUNNING
    )
    score: Mapped[int | None] = mapped_column(Integer)
    verdict: Mapped[Verdict | None] = mapped_column(_str_enum(Verdict))
    error: Mapped[str | None] = mapped_column(String(64))
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    # The release the diff rules compared against; null when there was none to compare.
    baseline_version: Mapped[str | None] = mapped_column(String(256))
    # Human-readable before/after summary for the diff view (packsentinel_rules.diff_rules).
    diff_summary: Mapped[dict[str, Any] | None]
    # Dynamic analysis (sandbox). Null when it was not needed or the sandbox is disabled;
    # otherwise queued, done, error or unavailable. A failed sandbox run is never "clean".
    dynamic_status: Mapped[str | None] = mapped_column(String(16))
    dynamic_runtime: Mapped[str | None] = mapped_column(String(16))  # runsc, or runc (demo)
    dynamic_detail: Mapped[str | None] = mapped_column(String(200))
    started_at: Mapped[datetime] = mapped_column(server_default=func.now())
    finished_at: Mapped[datetime | None]

    package_version: Mapped[PackageVersion] = relationship(back_populates="analyses")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", order_by="Finding.weight.desc()"
    )


class Finding(Base):
    __tablename__ = "finding"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis.id", ondelete="CASCADE"), index=True
    )
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    family: Mapped[SignalFamily] = mapped_column(_str_enum(SignalFamily))
    severity: Mapped[Severity] = mapped_column(_str_enum(Severity))
    weight: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[float] = mapped_column(Float)
    message: Mapped[str] = mapped_column(Text)
    file_path: Mapped[str | None] = mapped_column(Text)
    line: Mapped[int | None] = mapped_column(Integer)
    evidence: Mapped[str | None] = mapped_column(Text)

    analysis: Mapped[Analysis] = relationship(back_populates="findings")


class Scan(Base):
    """One CI run's lockfile, checked against the policy it was sent with.

    The policy is stored as sent, and gate decisions are computed when the scan is read,
    so a scan always reflects the latest finished analyses.
    """

    __tablename__ = "scan"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    # Owner. Null only for scans made before API keys existed, or with auth disabled in
    # development; those are visible to no organization.
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organization.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[str] = mapped_column(String(32))  # "cli", "github-action"
    repository: Mapped[str | None] = mapped_column(String(200))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    policy: Mapped[dict[str, Any]]
    # Lockfile entries the server cannot check (git, file, other registries).
    unverifiable: Mapped[list[str]] = mapped_column(default=list)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)

    items: Mapped[list["ScanItem"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class ScanItem(Base):
    __tablename__ = "scan_item"
    __table_args__ = (UniqueConstraint("scan_id", "package_version_id"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scan.id", ondelete="CASCADE"))
    package_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("package_version.id", ondelete="CASCADE"), index=True
    )
    integrity: Mapped[str | None] = mapped_column(String(400))  # as written in the lockfile
    dev: Mapped[bool] = mapped_column(Boolean, default=False)
    # Blast radius, as the lockfile's dependency graph gives it (see lockfile.LockedPackage).
    introduced_by: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")
    dep_path: Mapped[list[str]] = mapped_column(JSON, default=list, server_default="[]")

    scan: Mapped[Scan] = relationship(back_populates="items")
    package_version: Mapped[PackageVersion] = relationship()


# ---------------------------------------------------------------- organizations (M9)
class Organization(Base):
    __tablename__ = "organization"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ApiKey(Base):
    """A bearer key for the CLI, CI and the dashboard's server. Only a SHA-256 of the key
    is stored: keys are 190+ bits of randomness, so a slow hash adds nothing."""

    __tablename__ = "api_key"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organization.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(100))
    prefix: Mapped[str] = mapped_column(String(16))  # shown in listings to tell keys apart
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    scopes: Mapped[list[str]] = mapped_column(default=list)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_used_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]

    organization: Mapped[Organization] = relationship()


class AuditLog(Base):
    """Append-only record of security-relevant actions. Never updated or deleted by code.

    Entries form a hash chain (see db/audit_chain.py): each stores the hash of the entry
    before it, so editing, deleting or reordering a past entry is detectable.
    """

    __tablename__ = "audit_log"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organization.id", ondelete="SET NULL"), index=True
    )
    actor: Mapped[str] = mapped_column(String(120))  # "key:<prefix>", "admin-cli", "system"
    action: Mapped[str] = mapped_column(String(64))  # e.g. "api_key.create", "scan.create"
    target: Mapped[str | None] = mapped_column(String(300))
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # Set in Python, not by the database, because the time is part of the hashed content.
    created_at: Mapped[datetime] = mapped_column(
        default=lambda: datetime.now(UTC), server_default=func.now(), index=True
    )
    # Null only for entries written before the chain existed.
    seq: Mapped[int | None] = mapped_column(BigInteger, unique=True)
    prev_hash: Mapped[str | None] = mapped_column(String(64))
    entry_hash: Mapped[str | None] = mapped_column(String(64))


class Advisory(Base):
    """A published malicious-package advisory (OSV ``MAL-``) for a version we have seen.
    It overrides the score: the gate blocks the version even if it was allowed before."""

    __tablename__ = "advisory"
    __table_args__ = (UniqueConstraint("package_version_id", "advisory_id"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    package_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("package_version.id", ondelete="CASCADE"), index=True
    )
    advisory_id: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(16), default="osv")
    summary: Mapped[str | None] = mapped_column(String(300))
    published_at: Mapped[datetime | None]
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now(), index=True)

    package_version: Mapped[PackageVersion] = relationship()
