"""add analysis dynamic status

Revision ID: fd6780c61eb1
Revises: 6b4b4b9bf55b
Create Date: 2026-12-28 22:58:49.120360
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op


revision: str = "fd6780c61eb1"
down_revision: str | None = "6b4b4b9bf55b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("analysis", sa.Column("dynamic_status", sa.String(length=16), nullable=True))
    op.add_column("analysis", sa.Column("dynamic_runtime", sa.String(length=16), nullable=True))
    op.add_column("analysis", sa.Column("dynamic_detail", sa.String(length=200), nullable=True))


def downgrade() -> None:
    op.drop_column("analysis", "dynamic_detail")
    op.drop_column("analysis", "dynamic_runtime")
    op.drop_column("analysis", "dynamic_status")
