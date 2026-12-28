"""add analysis baseline version

Revision ID: 55e83e4f688b
Revises: c2c7745dce31
Create Date: 2026-12-28 18:10:46.245330
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "55e83e4f688b"
down_revision: str | None = "c2c7745dce31"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("analysis", sa.Column("baseline_version", sa.String(length=256), nullable=True))


def downgrade() -> None:
    op.drop_column("analysis", "baseline_version")
