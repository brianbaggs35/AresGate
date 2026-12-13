"""Whether threat intelligence is still on its way for an incident, so the AI can wait for it.

The services are asked about one address at a time and within their own limits (four minutes apart
on VirusTotal's free key), so an incident is often filed before they have said anything of its
addresses. An AI that reads it at once judges from less than AresGate will know a few minutes later,
and a verdict it gives then (that it is nothing) is one the services might have argued with. So a
first reading waits, for at most ``HOLD`` after the incident was filed, while a connected service
that is not held by its own limit has still to answer about one of its internet addresses. A
critical incident never waits, and neither does one whose lookups have failed: only an answer that
may still come is waited for.

An incident that was read before an answer arrived is read again when one does (see
``arrived``), so that what the services say is weighed whenever it comes.
"""

from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import ColumnElement, and_, exists, func, select
from sqlalchemy.orm import Session

from app.integrations import service
from app.intel import budget, candidates, run, store
from app.models import AiTriage, Incident, IntelLookup, IntelSubject

# How long after an incident is filed its first reading waits for the services, at the most.
HOLD: Final = timedelta(minutes=10)
# A lookup that failed is not waited for, and is not asked about again for this long
# (``candidates.RETRY``).
RETRY: Final = candidates.RETRY


def _asking(db: Session, now: datetime) -> list[run.Feed]:
    """The services that are asked about addresses now: connected and tested, and not held back by
    a limit of their own."""
    asking: list[run.Feed] = []
    for feed in run.FEEDS:
        row = service.rows_for(db, feed.definition.key).get(feed.connection.key)
        if row is None or row.last_success_at is None or "ip" not in feed.kinds:
            continue
        if budget.paused(db, feed.provider, now) is None:
            asking.append(feed)
    return asking


def coming(db: Session, incident: Incident, now: datetime) -> bool:
    """Whether a service that is asked will still say something of an internet address the incident
    involves: it has no answer kept, and no lookup of it has failed lately."""
    own = candidates.own_networks(db)
    addresses = [address for address in incident.addresses if candidates.sendable(address, own)]
    if not addresses:
        return False
    named = {str(address) for address in addresses}
    for feed in _asking(db, now):
        wanted = {
            str(address) for address in addresses if address.version == 4 or not feed.ipv4_only
        }
        answered = set(
            db.scalars(
                select(IntelSubject.subject).where(
                    IntelSubject.provider == feed.provider,
                    IntelSubject.kind == store.IP,
                    IntelSubject.subject.in_(named),
                )
            )
        )
        tried = {
            str(address)
            for address in db.scalars(
                select(IntelLookup.address).where(
                    IntelLookup.provider == feed.provider,
                    IntelLookup.kind == store.IP,
                    IntelLookup.address.in_(addresses),
                    IntelLookup.requested_at >= now - RETRY,
                    IntelLookup.outcome != store.PENDING,
                )
            )
        }
        if wanted - answered - tried:
            return True
    return False


def held(db: Session, incident: Incident, now: datetime, *, critical_from: int) -> bool:
    """Whether the incident's first reading should wait for the services a while longer: it was
    filed lately, it isn't critical and a service has still to answer about it."""
    return (
        incident.severity < critical_from
        and now - incident.created_at < HOLD
        and coming(db, incident, now)
    )


def arrived() -> ColumnElement[bool]:
    """Whether a service answered about one of an incident's internet addresses, with a report,
    after the incident was last read: SQL over an incident and its reading."""
    member = func.unnest(Incident.addresses).column_valued("member")
    return exists().where(
        and_(
            IntelSubject.kind == store.IP,
            IntelSubject.outcome == store.REPORTED,
            IntelSubject.first_checked_at > AiTriage.read_at,
            IntelSubject.subject == func.host(member),
        )
    )
