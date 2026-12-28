"""create scan and scan_item tables

Revision ID: 6b4b4b9bf55b
Revises: baf84c3f3e7e
Create Date: 2026-12-28 18:47:11.678385
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "6b4b4b9bf55b"
down_revision: str | None = "baf84c3f3e7e"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scan",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("repository", sa.String(length=200), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column(
            "policy",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column(
            "unverifiable",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan")),
    )
    op.create_index(op.f("ix_scan_created_at"), "scan", ["created_at"], unique=False)
    op.create_table(
        "scan_item",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("package_version_id", sa.Uuid(), nullable=False),
        sa.Column("integrity", sa.String(length=400), nullable=True),
        sa.Column("dev", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["package_version_id"],
            ["package_version.id"],
            name=op.f("fk_scan_item_package_version_id_package_version"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"], ["scan.id"], name=op.f("fk_scan_item_scan_id_scan"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_item")),
        sa.UniqueConstraint("scan_id", "package_version_id", name=op.f("uq_scan_item_scan_id")),
    )
    op.create_index(
        op.f("ix_scan_item_package_version_id"), "scan_item", ["package_version_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_scan_item_package_version_id"), table_name="scan_item")
    op.drop_table("scan_item")
    op.drop_index(op.f("ix_scan_created_at"), table_name="scan")
    op.drop_table("scan")
