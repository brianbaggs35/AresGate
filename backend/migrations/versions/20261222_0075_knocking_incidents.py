"""Keep whether an incident only knocked at the door, and whether that is background

Revision ID: 0075
Revises: 0074
Create Date: 2026-12-22
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0075"
down_revision: str | Sequence[str] | None = "0074"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None
# Alembic reads these by name, so they're exported, which also tells CodeQL they're used.
__all__ = ["branch_labels", "depends_on", "down_revision", "revision"]


def upgrade() -> None:
    # Empty for the incidents there are: the engine works each out from its signals.
    op.add_column(
        "incidents", sa.Column("knocking", sa.Boolean(), nullable=True), if_not_exists=True
    )
    op.add_column(
        "threat_settings",
        sa.Column("quiet_knocking", sa.Boolean(), server_default="true", nullable=False),
        if_not_exists=True,
    )


def downgrade() -> None:
    op.drop_column("threat_settings", "quiet_knocking", if_exists=True)
    op.drop_column("incidents", "knocking", if_exists=True)
