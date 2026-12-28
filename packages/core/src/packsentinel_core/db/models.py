"""Global package data (docs/08-data-model.md). Shared by every organization."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    Enum,
    ForeignKey,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from packsentinel_core.domain import Ecosystem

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
