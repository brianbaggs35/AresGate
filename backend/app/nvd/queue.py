"""Which CVE is asked about next.

The CVEs wanted are those that recent incidents name, the most recent incident first, and then
those Wazuh found in the software on the monitored machines, the most serious first. One that has
never been asked about comes before one whose answer has gone stale. An answer goes stale at a pace
that follows how it can change: NVD scores a new CVE some days after it is published, and CISA adds
a CVE to its exploited list whenever exploitation is seen, so a record with no score, and a CVE NVD
has not received, are asked about again after a day, a scored one that is not on CISA's list after
three, and one that is on it after two weeks, since that is not taken off.
"""

from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Event, Incident, IncidentSignal, NvdCve
from app.nvd import cves, store

UNSETTLED_FRESH: Final = timedelta(days=1)
SCORED_FRESH: Final = timedelta(days=3)
EXPLOITED_FRESH: Final = timedelta(weeks=2)
# Incidents seen this recently are worth knowing the CVEs of.
RECENT: Final = timedelta(days=30)
# How many signals are read for CVEs, the most recent incident's first.
SIGNALS: Final = 2000
# How many of the CVEs found on the machines are wanted, the most serious first.
FOUND: Final = 2000


def stale(row: NvdCve | None, now: datetime) -> bool:
    """Whether a CVE has to be asked about: it never was, or what is kept has gone stale."""
    if row is None:
        return True
    if row.state == store.UNKNOWN or row.score is None:
        fresh = UNSETTLED_FRESH
    else:
        fresh = EXPLOITED_FRESH if row.exploited else SCORED_FRESH
    return now - row.checked_at >= fresh


def named(db: Session, now: datetime) -> list[str]:
    """The CVEs recent incidents name, the most recent first."""
    rows = db.execute(
        select(IncidentSignal.summary, IncidentSignal.signature, IncidentSignal.evidence)
        .join(Incident, Incident.id == IncidentSignal.incident_id)
        .where(Incident.last_seen_at >= now - RECENT)
        .order_by(
            Incident.last_seen_at.desc(),
            IncidentSignal.occurred_at.desc(),
            # Signals stored at the same moment keep the order they were stored in.
            IncidentSignal.id,
        )
        .limit(SIGNALS)
    )
    return cves.merge(cves.named_by(*row) for row in rows)


def found(db: Session) -> list[str]:
    """The CVEs found on the monitored machines, the most serious first and then the newest. They
    are no part of any incident, since a flaw is not an attack. An event of one is kept until
    retention removes it, and made again while the machine still has the flaw."""
    rows = db.scalars(
        select(Event.signature)
        .where(Event.kind == "vulnerability", Event.signature.is_not(None))
        .group_by(Event.signature)
        .order_by(
            func.max(Event.severity).desc(),
            func.max(Event.occurred_at).desc(),
            Event.signature,
        )
        .limit(FOUND)
    )
    return cves.merge(cves.ids_in(signature) for signature in rows)


def next_wanted(db: Session, now: datetime, *, skip: frozenset[str] = frozenset()) -> str | None:
    """The CVE to ask about next, or None if there is none. ``skip`` holds those that are not to be
    asked about for now."""
    wanted = cves.merge((named(db, now), found(db)))
    ordered = [cve_id for cve_id in wanted if cve_id not in skip]
    if not ordered:
        return None
    kept = store.load(db, ordered)
    due = [cve_id for cve_id in ordered if stale(kept.get(cve_id), now)]
    if not due:
        return None
    # Never asked, then stale, each in the order they are wanted.
    return next((cve_id for cve_id in due if cve_id not in kept), due[0])
