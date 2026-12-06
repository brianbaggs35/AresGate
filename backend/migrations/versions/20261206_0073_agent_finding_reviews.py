"""Keep what the owner decided about an agent's finding, so Mission control stops listing it

Revision ID: 0073
Revises: 0072
Create Date: 2026-12-06
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0073"
down_revision: str | Sequence[str] | None = "0072"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None
# Alembic reads these by name, so they're exported, which also tells CodeQL they're used.
__all__ = ["branch_labels", "depends_on", "down_revision", "revision"]


def upgrade() -> None:
    op.create_table(
        "agent_finding_reviews",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("agent_id", sa.BigInteger(), nullable=False),
        sa.Column("finding", sa.String(length=300), nullable=False),
        sa.Column("decision", sa.String(length=8), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "decision IN ('verified', 'safe')", name=op.f("ck_agent_finding_reviews_decision")
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["agents.id"],
            name=op.f("fk_agent_finding_reviews_agent_id_agents"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agent_finding_reviews")),
        sa.UniqueConstraint(
            "agent_id", "finding", name="uq_agent_finding_reviews_agent_id_finding"
        ),
        if_not_exists=True,
    )


def downgrade() -> None:
    op.drop_table("agent_finding_reviews", if_exists=True)
