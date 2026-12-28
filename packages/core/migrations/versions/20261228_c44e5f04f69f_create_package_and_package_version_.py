"""create package and package_version tables

Revision ID: c44e5f04f69f
Revises:
Create Date: 2026-12-28 14:18:37.943901
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c44e5f04f69f"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "package",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "ecosystem",
            sa.Enum("npm", name="ecosystem", native_enum=False, length=16),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=214), nullable=False),
        sa.Column("first_published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_package")),
        sa.UniqueConstraint("ecosystem", "name", name=op.f("uq_package_ecosystem")),
    )
    op.create_table(
        "package_version",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("package_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.String(length=256), nullable=False),
        sa.Column("integrity", sa.String(length=200), nullable=True),
        sa.Column("sha512", sa.String(length=128), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("tarball_url", sa.Text(), nullable=True),
        sa.Column("artifact_key", sa.Text(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "maintainers",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column("has_provenance", sa.Boolean(), nullable=True),
        sa.Column("has_install_script", sa.Boolean(), nullable=True),
        sa.Column("previous_version", sa.String(length=256), nullable=True),
        sa.Column("file_count", sa.Integer(), nullable=True),
        sa.Column("unpacked_bytes", sa.BigInteger(), nullable=True),
        sa.Column(
            "ingest_status",
            sa.Enum(
                "pending", "fetched", "error", name="ingeststatus", native_enum=False, length=16
            ),
            nullable=False,
        ),
        sa.Column("ingest_error", sa.String(length=64), nullable=True),
        sa.Column("ingest_detail", sa.Text(), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["package_id"],
            ["package.id"],
            name=op.f("fk_package_version_package_id_package"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_package_version")),
        sa.UniqueConstraint("package_id", "version", name=op.f("uq_package_version_package_id")),
    )
    op.create_index(op.f("ix_package_version_sha512"), "package_version", ["sha512"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_package_version_sha512"), table_name="package_version")
    op.drop_table("package_version")
    op.drop_table("package")
