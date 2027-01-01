"""What the owner tells the AI about their network, moved to the AI settings and made longer

It was a line of up to 500 characters under threat detection, which only the judging of incidents
and kinds of incident was told. What was written there is carried over.

Revision ID: 0078
Revises: 0077
Create Date: 2027-01-01
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0078"
down_revision: str | Sequence[str] | None = "0077"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None
# Alembic reads these by name, so they're exported, which also tells CodeQL they're used.
__all__ = ["branch_labels", "depends_on", "down_revision", "revision"]

CARRY_OVER = """
INSERT INTO ai_settings (id, enabled, redaction, usage_level, network_context, updated_at)
SELECT 1, false, 'balanced', 'medium', notes, now() FROM threat_settings WHERE notes <> ''
ON CONFLICT (id) DO UPDATE SET network_context = excluded.network_context
"""

CARRY_BACK = """
UPDATE threat_settings SET notes = left(ai_settings.network_context, 500) FROM ai_settings
"""


def _has_notes() -> bool:
    columns = sa.inspect(op.get_bind()).get_columns("threat_settings")
    return any(column["name"] == "notes" for column in columns)


def upgrade() -> None:
    op.add_column(
        "ai_settings",
        sa.Column("network_context", sa.Text(), server_default="", nullable=False),
        if_not_exists=True,
    )
    op.add_column(
        "ai_settings",
        sa.Column("network_context_updated_at", sa.DateTime(timezone=True), nullable=True),
        if_not_exists=True,
    )
    # Run a second time, there is nothing left to carry over.
    if _has_notes():
        op.execute(CARRY_OVER)
        op.drop_column("threat_settings", "notes")


def downgrade() -> None:
    op.add_column(
        "threat_settings",
        sa.Column("notes", sa.String(length=500), server_default="", nullable=False),
        if_not_exists=True,
    )
    op.execute(CARRY_BACK)
    op.alter_column("threat_settings", "notes", server_default=None)
    op.drop_column("ai_settings", "network_context_updated_at", if_exists=True)
    op.drop_column("ai_settings", "network_context", if_exists=True)
