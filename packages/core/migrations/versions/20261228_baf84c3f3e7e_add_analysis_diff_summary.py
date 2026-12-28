"""add analysis diff summary

Revision ID: baf84c3f3e7e
Revises: 55e83e4f688b
Create Date: 2026-12-28 18:20:22.026458
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "baf84c3f3e7e"
down_revision: str | None = "55e83e4f688b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "analysis",
        sa.Column(
            "diff_summary",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("analysis", "diff_summary")
