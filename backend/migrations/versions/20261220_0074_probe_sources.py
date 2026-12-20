"""Learn the internet addresses that only scan, and keep which incidents are only their scanning

Revision ID: 0074
Revises: 0073
Create Date: 2026-12-20
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0074"
down_revision: str | Sequence[str] | None = "0073"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None
# Alembic reads these by name, so they're exported, which also tells CodeQL they're used.
__all__ = ["branch_labels", "depends_on", "down_revision", "revision"]


def upgrade() -> None:
    op.create_table(
        "probe_sources",
        sa.Column("address", sa.String(length=45), nullable=False),
        sa.Column("block", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=10), nullable=False),
        sa.Column("reason", sa.String(length=300), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scans", sa.Integer(), nullable=False),
        sa.Column("days", sa.Integer(), nullable=False),
        sa.Column("ports", sa.Integer(), nullable=False),
        sa.Column("signals", sa.Integer(), nullable=False),
        sa.Column("others", sa.Integer(), nullable=False),
        sa.Column("escalations", sa.Integer(), nullable=False),
        sa.Column("escalated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ai_quiet", sa.Integer(), nullable=False),
        sa.Column("internet_scanner", sa.Boolean(), nullable=False),
        sa.Column("owner_call", sa.String(length=8), nullable=True),
        sa.Column("owner_call_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("learned_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status_changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('watching', 'scanner', 'turned', 'loud')",
            name=op.f("ck_probe_sources_status"),
        ),
        sa.CheckConstraint(
            "owner_call IS NULL OR owner_call IN ('scanner', 'loud')",
            name=op.f("ck_probe_sources_owner_call"),
        ),
        sa.PrimaryKeyConstraint("address", name=op.f("pk_probe_sources")),
        if_not_exists=True,
    )
    op.create_index(
        "ix_probe_sources_status_last_seen_at",
        "probe_sources",
        ["status", "last_seen_at"],
        if_not_exists=True,
    )
    op.create_index("ix_probe_sources_block", "probe_sources", ["block"], if_not_exists=True)
    op.add_column(
        "incidents",
        sa.Column("scanner", sa.Boolean(), server_default="false", nullable=False),
        if_not_exists=True,
    )


def downgrade() -> None:
    op.drop_column("incidents", "scanner", if_exists=True)
    op.drop_table("probe_sources", if_exists=True)
