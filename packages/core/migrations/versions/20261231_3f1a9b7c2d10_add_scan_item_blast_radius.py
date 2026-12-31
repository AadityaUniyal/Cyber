"""add scan item blast radius

Revision ID: 3f1a9b7c2d10
Revises: c9acfe8c2666
Create Date: 2026-12-31 10:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "3f1a9b7c2d10"
down_revision: str | None = "c9acfe8c2666"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scan_item", sa.Column("introduced_by", sa.JSON(), server_default="[]", nullable=False)
    )
    op.add_column(
        "scan_item", sa.Column("dep_path", sa.JSON(), server_default="[]", nullable=False)
    )


def downgrade() -> None:
    op.drop_column("scan_item", "dep_path")
    op.drop_column("scan_item", "introduced_by")
