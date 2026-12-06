"""The packets of a threat, caught while it is going on.

When the owner has allowed it (ntopng's ``capture_threats`` option), a threat that is still going
on gets a few seconds of its address's packets from ntopng, so that what it sent can be seen after
it has passed. Only a threat is captured: the incident is in the threat lane, was seen a moment
ago and is not yet handled. It is captured a few times at most, each a while after the last, and
what is kept is the first of the packets with the first bytes of what each carried. It goes when
the incident does, and it is never sent to the AI."""

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import captures
from app.config import Settings
from app.incidents import attention, filters
from app.integrations import netguard, registry, service
from app.integrations.client import Recorder, Target
from app.integrations.service import Status
from app.models import Incident, IncidentCapture, utcnow
from app.threats import settings as threat_settings

logger = logging.getLogger(__name__)

DEFINITION = registry.INTEGRATIONS["ntopng"]
CONNECTION = DEFINITION.connections[0]
# How long each capture listens.
SECONDS: Final = 10
# The most captures an incident gets, and the least time between two of them.
MOST: Final = 3
SPACING: Final = timedelta(minutes=20)
# How recently an incident must have been seen to be going on.
ACTIVE: Final = timedelta(minutes=10)
# How many of a capture's packets are kept.
KEEP: Final = 100
# How often the loop looks for a threat to capture, and how long it waits after a failure.
INTERVAL: Final = timedelta(seconds=30)
RETRY: Final = timedelta(minutes=5)
GOING_ON: Final = ("open", "investigating")


@dataclass(frozen=True)
class Wanted:
    incident_id: int
    host: str


def capture_threats(target: Target) -> bool:
    """Whether the owner allowed the packets of threats to be captured."""
    return target.options.get("capture_threats") == "yes"


def next_wanted(db: Session, now: datetime) -> Wanted | None:
    """The threat that is going on and is most likely real, which has no capture that is recent or
    all it may have. None when there is none."""
    by = attention.lane_clauses(filters.load(db).confidence_floor, threat_settings.load(db))
    taken = (
        select(
            IncidentCapture.incident_id,
            func.count().label("count"),
            func.max(IncidentCapture.taken_at).label("last"),
        )
        .group_by(IncidentCapture.incident_id)
        .subquery()
    )
    rows = db.execute(
        select(Incident.id, Incident.subject)
        .outerjoin(taken, taken.c.incident_id == Incident.id)
        .where(
            by[attention.Lane.THREAT],
            Incident.status.in_(GOING_ON),
            Incident.last_seen_at > now - ACTIVE,
            func.coalesce(taken.c.count, 0) < MOST,
            func.coalesce(taken.c.last, now - SPACING - SPACING) < now - SPACING,
        )
        .order_by(Incident.confidence.desc(), Incident.last_seen_at.desc())
        .limit(20)
    )
    for incident_id, subject in rows:
        host = captures.valid_host(subject)
        if host is not None:
            return Wanted(incident_id, host)
    return None


def _start(
    new_session: Callable[[], Session], settings: Settings, now: datetime
) -> tuple[Target, Wanted] | None:
    with new_session() as db:
        row = service.rows_for(db, DEFINITION.key).get(CONNECTION.key)
        if row is None or service.connection_status(row) is not Status.CONNECTED:
            return None
        try:
            target = service.load_target(db, settings, DEFINITION, CONNECTION, row)
        except service.Incomplete:
            return None
        if not capture_threats(target):
            return None
        wanted = next_wanted(db, now)
        return None if wanted is None else (target, wanted)


def save(db: Session, wanted: Wanted, taken: captures.Capture, now: datetime) -> None:
    db.add(
        IncidentCapture(
            incident_id=wanted.incident_id,
            host=wanted.host,
            taken_at=now,
            seconds=SECONDS,
            total=taken.total,
            skipped=taken.skipped,
            size=taken.bytes,
            cut=taken.cut,
            protocols=[[name, count] for name, count in taken.protocols],
            packets=[
                {
                    "at": packet.at.isoformat(),
                    "source": packet.source,
                    "destination": packet.destination,
                    "protocol": packet.protocol,
                    "source_port": packet.source_port,
                    "destination_port": packet.destination_port,
                    "length": packet.length,
                    "flags": packet.flags,
                    "preview": packet.preview,
                }
                for packet in taken.packets[:KEEP]
            ],
        )
    )


def _keep(new_session: Callable[[], Session], wanted: Wanted, taken: captures.Capture) -> None:
    with new_session() as db:
        # The incident may have been removed while ntopng listened.
        if db.get(Incident, wanted.incident_id) is not None:
            save(db, wanted, taken, utcnow())
            db.commit()


async def capture_once(
    new_session: Callable[[], Session], settings: Settings, recorder: Recorder
) -> bool:
    """Captures the packets of one threat, if one is wanted, and keeps them. Returns whether a
    capture was asked for. A capture that fails raises ``CaptureFailed``."""
    started = await asyncio.to_thread(_start, new_session, settings, utcnow())
    if started is None:
        return False
    target, wanted = started
    policy = service.policy_for(CONNECTION, netguard.HOME_NETWORK)
    taken = await captures.take(target, recorder, policy, wanted.host, SECONDS)
    await asyncio.to_thread(_keep, new_session, wanted, taken)
    return True


async def run(
    new_session: Callable[[], Session],
    settings: Settings,
    recorder: Recorder,
    *,
    enabled: bool = True,
    interval: timedelta = INTERVAL,
) -> None:
    """Looks for a threat to capture, again and again, until cancelled. A failure is logged, and
    the loop waits before it tries again, because it must never stop the worker."""
    while True:
        wait = interval
        if enabled:
            try:
                await capture_once(new_session, settings, recorder)
            except captures.CaptureFailed as failed:
                logger.info("The packets of a threat couldn't be captured: %s", failed)
                wait = RETRY
            except Exception:
                logger.exception("Couldn't capture the packets of a threat")
                wait = RETRY
        await asyncio.sleep(wait.total_seconds())
