"""Autopilot: whether AresGate runs itself, and what it has tidied while it did."""

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, CheckConstraint, Identity, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UTCDateTime, utcnow


class AutopilotSettings(Base):
    """Whether Autopilot is on. There is only ever one row, and none until the owner first turns it
    on: it is off until then."""

    __tablename__ = "autopilot_settings"
    __table_args__ = (CheckConstraint("id = 1", name="single_row"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1, autoincrement=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class AutopilotAction(Base):
    """One thing Autopilot tidied: which incidents it closed, or which finding of an agent it
    cleared from Mission control, and how to take it back. ``key`` says what it was done to, so
    that something the owner took back is not done again."""

    __tablename__ = "autopilot_actions"
    __table_args__ = (
        CheckConstraint("kind IN ('duplicates', 'stale', 'knocked', 'finding')", name="kind"),
        Index("ix_autopilot_actions_key", "key"),
        Index("ix_autopilot_actions_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    kind: Mapped[str] = mapped_column(String(10))
    key: Mapped[str] = mapped_column(String(320))
    title: Mapped[str] = mapped_column(String(200))
    detail: Mapped[str] = mapped_column(Text, default="")
    incident_ids: Mapped[list[int]] = mapped_column(ARRAY(BigInteger), default=list)
    undo: Mapped[dict[str, object]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    undone_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
