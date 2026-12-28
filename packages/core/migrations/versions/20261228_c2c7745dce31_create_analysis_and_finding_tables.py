"""create analysis and finding tables

Revision ID: c2c7745dce31
Revises: c44e5f04f69f
Create Date: 2026-12-28 17:42:33.031857
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c2c7745dce31"
down_revision: str | None = "c44e5f04f69f"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "analysis",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("package_version_id", sa.Uuid(), nullable=False),
        sa.Column("analyzer_version", sa.String(length=32), nullable=False),
        sa.Column("ruleset_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "running", "done", "error", name="analysisstatus", native_enum=False, length=16
            ),
            nullable=False,
        ),
        sa.Column("score", sa.Integer(), nullable=True),
        sa.Column(
            "verdict",
            sa.Enum(
                "allow", "warn", "block", "error", name="verdict", native_enum=False, length=16
            ),
            nullable=True,
        ),
        sa.Column("error", sa.String(length=64), nullable=True),
        sa.Column("truncated", sa.Boolean(), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["package_version_id"],
            ["package_version.id"],
            name=op.f("fk_analysis_package_version_id_package_version"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_analysis")),
        sa.UniqueConstraint(
            "package_version_id",
            "analyzer_version",
            "ruleset_hash",
            name=op.f("uq_analysis_package_version_id"),
        ),
    )
    op.create_index(
        op.f("ix_analysis_package_version_id"), "analysis", ["package_version_id"], unique=False
    )
    op.create_table(
        "finding",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("analysis_id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column(
            "family",
            sa.Enum(
                "static",
                "meta",
                "diff",
                "dynamic",
                name="signalfamily",
                native_enum=False,
                length=16,
            ),
            nullable=False,
        ),
        sa.Column(
            "severity",
            sa.Enum(
                "info",
                "low",
                "medium",
                "high",
                "critical",
                name="severity",
                native_enum=False,
                length=16,
            ),
            nullable=False,
        ),
        sa.Column("weight", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("file_path", sa.Text(), nullable=True),
        sa.Column("line", sa.Integer(), nullable=True),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analysis.id"],
            name=op.f("fk_finding_analysis_id_analysis"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding")),
    )
    op.create_index(op.f("ix_finding_analysis_id"), "finding", ["analysis_id"], unique=False)
    op.create_index(op.f("ix_finding_rule_id"), "finding", ["rule_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_finding_rule_id"), table_name="finding")
    op.drop_index(op.f("ix_finding_analysis_id"), table_name="finding")
    op.drop_table("finding")
    op.drop_index(op.f("ix_analysis_package_version_id"), table_name="analysis")
    op.drop_table("analysis")
