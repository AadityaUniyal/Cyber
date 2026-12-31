"""add package version provenance result

Revision ID: 9d4f2a6e8c31
Revises: 7c2e4d9a1b55
Create Date: 2026-12-31 14:30:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "9d4f2a6e8c31"
down_revision: str | None = "7c2e4d9a1b55"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "package_version", sa.Column("provenance_status", sa.String(length=16), nullable=True)
    )
    op.add_column(
        "package_version", sa.Column("provenance_repo", sa.String(length=300), nullable=True)
    )
    op.add_column(
        "package_version", sa.Column("provenance_detail", sa.String(length=300), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("package_version", "provenance_detail")
    op.drop_column("package_version", "provenance_repo")
    op.drop_column("package_version", "provenance_status")
