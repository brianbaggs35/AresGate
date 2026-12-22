"""Add Autopilot's switch and the record of what it tidied

Revision ID: 0076
Revises: 0075
Create Date: 2026-12-22
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0076"
down_revision: str | Sequence[str] | None = "0075"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None
# Alembic reads these by name, so they're exported, which also tells CodeQL they're used.
__all__ = ["branch_labels", "depends_on", "down_revision", "revision"]


def upgrade() -> None:
    op.create_table(
        "autopilot_settings",
        sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 1", name=op.f("ck_autopilot_settings_single_row")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_autopilot_settings")),
        if_not_exists=True,
    )
    op.create_table(
        "autopilot_actions",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("kind", sa.String(length=10), nullable=False),
        sa.Column("key", sa.String(length=320), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("incident_ids", postgresql.ARRAY(sa.BigInteger()), nullable=False),
        sa.Column("undo", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("undone_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "kind IN ('duplicates', 'stale', 'knocked', 'finding')",
            name=op.f("ck_autopilot_actions_kind"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_autopilot_actions")),
        if_not_exists=True,
    )
    op.create_index("ix_autopilot_actions_key", "autopilot_actions", ["key"], if_not_exists=True)
    op.create_index(
        "ix_autopilot_actions_created_at",
        "autopilot_actions",
        ["created_at"],
        if_not_exists=True,
    )


def downgrade() -> None:
    op.drop_table("autopilot_actions", if_exists=True)
    op.drop_table("autopilot_settings", if_exists=True)
