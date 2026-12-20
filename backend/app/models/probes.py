"""Probe sources: the internet addresses AresGate has seen only scanning, learned over time (see
``app/probes``)."""

from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UTCDateTime, utcnow

# What AresGate makes of an address: seen scanning but not often enough to say (``watching``), a
# scanner whose scanning is set aside (``scanner``), a scanner that went on to more than scanning
# (``turned``), or one the owner said to keep loud whatever it has done (``loud``).
STATUSES = ("watching", "scanner", "turned", "loud")
# What the owner can say of an address: it is a scanner, or it is never to be treated as one.
CALLS = ("scanner", "loud")


class ProbeSource(Base):
    """What AresGate has learned of one internet address that has scanned the network.

    An internet-wide scanner (a search engine of open ports, a botnet looking for a flaw) turns up
    again and again, at every address, so the address itself is the best clue that its next alert
    is more of the same. The row keeps what that is based on, summed over every incident the
    address was behind, and outlives them. Nothing about an address that went on to more than
    scanning is ever set aside again: ``turned`` is a scanner that did."""

    __tablename__ = "probe_sources"
    __table_args__ = (
        CheckConstraint("status IN ('watching', 'scanner', 'turned', 'loud')", name="status"),
        CheckConstraint(
            "owner_call IS NULL OR owner_call IN ('scanner', 'loud')", name="owner_call"
        ),
        Index("ix_probe_sources_status_last_seen_at", "status", "last_seen_at"),
        Index("ix_probe_sources_block", "block"),
    )

    address: Mapped[str] = mapped_column(String(45), primary_key=True)
    # The block of addresses it is in (its /24 or /64): scanners are rented by the block.
    block: Mapped[str | None] = mapped_column(String(64), default=None)
    status: Mapped[str] = mapped_column(String(10), default="watching")
    # The plain words for why it has that status, which the owner and the AI both read.
    reason: Mapped[str] = mapped_column(String(300), default="")
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # How many of its incidents were only scanning, on how many different days, and across how
    # many different destination ports (a sweep touches many).
    scans: Mapped[int] = mapped_column(Integer, default=0)
    days: Mapped[int] = mapped_column(Integer, default=0)
    ports: Mapped[int] = mapped_column(Integer, default=0)
    # How many signals those incidents held in all.
    signals: Mapped[int] = mapped_column(Integer, default=0)
    # How many of its incidents were something else, and how many of those went beyond scanning
    # (tried a flaw, did what a break-in does, was part of a chain, was called a threat by the owner
    # or an AI that read it). The most recent of those is when it ``turned``.
    others: Mapped[int] = mapped_column(Integer, default=0)
    escalations: Mapped[int] = mapped_column(Integer, default=0)
    escalated_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    # How many of its incidents an AI read on its own and called a probe or noise.
    ai_quiet: Mapped[int] = mapped_column(Integer, default=0)
    # GreyNoise says it scans the whole internet (it has seen it do so, and it isn't a business
    # service), as it last answered.
    internet_scanner: Mapped[bool] = mapped_column(Boolean, default=False)
    # The owner's word on it, which comes before anything learned.
    owner_call: Mapped[str | None] = mapped_column(String(8), default=None)
    owner_call_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    # When what is above was last worked out, and when the status last changed.
    learned_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    status_changed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
