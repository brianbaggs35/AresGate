"""What AresGate already knows of an incident's addresses and names, for the AI to weigh.

A reading that sees one incident alone judges what the rules found. Most of what settles a
doubt is elsewhere: whether the same address, or the same name that was looked up or asked for, was
in an incident before, and how that ended (the owner dismissed it, or called it a threat, or the AI
read it as scanning), and what the threat-intelligence services say of the names as well as the
addresses. This module tells the AI both, so that it uses everything there is before it says that an
incident is nothing or that it is serious.

Only internet addresses and names count: an address on the home network is in a great many
incidents and says nothing of an attacker. An address goes through the redactor as it does
everywhere else in a prompt; a name on the internet is shown as it is, as it is in the wire lines.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.ai.redaction import Redactor
from app.incidents import wire as incident_wire
from app.intel import candidates, subjects
from app.intel import store as intel_store
from app.models import AiTriage, Incident, IncidentSignal, IntelSubject

# How far back an earlier incident counts, and how many are told of.
LOOKBACK: Final = timedelta(days=90)
MAX_EARLIER: Final = 8
# How many of the most recent incidents are searched for a name, and how many names are used.
INCIDENTS: Final = 300
MAX_NAMES: Final = 8

EARLIER_HEADING: Final = (
    "Earlier incidents about the same internet addresses or names, newest first (how they ended "
    "says what the owner and the AI made of them; the same address or name does not make this "
    "one the same):"
)


def names_of(wire: incident_wire.Wire) -> list[str]:
    """The names on the internet an incident's wire evidence holds: the name a client asked for in
    its handshake, the host of a web request and a name that was looked up, each once, as they
    would be searched for. Names that are not on the internet, and addresses, are left out."""
    found: dict[str, None] = {}
    said = (
        *(each.certificate.get("sni") for each in wire.certificates),
        *(each.request.get("host") for each in wire.requests),
        *(each.lookup.get("name") for each in wire.lookups),
    )
    for text in said:
        if not text:
            continue
        try:
            subject = subjects.parse(text)
        except subjects.Refusal:
            continue
        if subject.kind == "domain":
            found.setdefault(subject.host)
    return list(found)[:MAX_NAMES]


def _public(db: Session, incident: Incident) -> list[candidates.Address]:
    """The addresses of the incident that are on the internet and not the home's own."""
    own = candidates.own_networks(db)
    return [each for each in incident.addresses if candidates.sendable(each, own)]


@dataclass(frozen=True)
class Earlier:
    """An incident that came before, and why it is told of."""

    incident: Incident
    reading: AiTriage | None
    # What it shares with this one: addresses, or names.
    shared: list[str]


def _by_name(db: Session, incident: Incident, names: list[str], since: datetime) -> dict[int, str]:
    """Which of the most recent incidents other than this one saw each of the names on the wire,
    and the name: the first of them that did."""
    if not names:
        return {}
    wire = IncidentSignal.evidence["wire"]
    seen = (
        func.rtrim(func.lower(wire["certificate"]["sni"].astext), "."),
        func.rtrim(func.lower(wire["lookup"]["name"].astext), "."),
        func.rtrim(func.lower(wire["request"]["host"].astext), "."),
    )
    recent = (
        select(Incident.id)
        .where(Incident.id != incident.id, Incident.last_seen_at >= since)
        .order_by(Incident.last_seen_at.desc())
        .limit(INCIDENTS)
        .scalar_subquery()
    )
    rows = db.execute(
        select(IncidentSignal.incident_id, *seen).where(
            IncidentSignal.incident_id.in_(recent),
            IncidentSignal.evidence["wire"].is_not(None),
            or_(*(each.in_(names) for each in seen)),
        )
    )
    found: dict[int, str] = {}
    for incident_id, *texts in rows:
        # The database matched the signal by one of them, so one of them is a name asked about.
        found.setdefault(incident_id, next(text for text in texts if text in names))
    return found


def earlier(db: Session, incident: Incident, names: list[str], now: datetime) -> list[Earlier]:
    """The incidents before this one that involved one of its internet addresses, or whose wire
    evidence holds one of its names, newest first."""
    since = now - LOOKBACK
    shared: dict[int, list[str]] = {}
    addresses = _public(db, incident)
    if addresses:
        rows = db.execute(
            select(Incident.id, Incident.addresses)
            .where(
                Incident.id != incident.id,
                Incident.last_seen_at >= since,
                Incident.addresses.overlap(addresses),
            )
            .order_by(Incident.last_seen_at.desc())
            .limit(INCIDENTS)
        )
        mine = {str(each) for each in addresses}
        for found, held in rows:
            # The database matched them by an address, so there is at least one in common.
            shared[found] = [str(each) for each in held if str(each) in mine]
    for found, name in _by_name(db, incident, [name.lower() for name in names], since).items():
        shared.setdefault(found, []).append(name)
    if not shared:
        return []
    rows = db.execute(
        select(Incident, AiTriage)
        .outerjoin(AiTriage, AiTriage.incident_id == Incident.id)
        .where(Incident.id.in_(list(shared)))
        .order_by(Incident.last_seen_at.desc(), Incident.id.desc())
        .limit(MAX_EARLIER)
    )
    return [Earlier(found, reading, shared[found.id]) for found, reading in rows]


def how_it_ended(item: Earlier) -> str:
    """What became of an earlier incident, in a few words: the owner's word first, then the AI's
    reading, then where it stands."""
    parts: list[str] = []
    if item.incident.verdict:
        parts.append(f"the owner called it {item.incident.verdict.replace('_', ' ')}")
    if item.reading is not None:
        parts.append(
            f"the AI read it as {item.reading.classification} ({item.reading.confidence}% sure)"
        )
    parts.append(f"it is {item.incident.status}")
    return ", ".join(parts)


def earlier_line(item: Earlier, redactor: Redactor) -> str:
    """One earlier incident in a line: when, what and with how many signals, which address or name
    it shares, and how it ended."""
    found = item.incident
    shares = ", ".join(
        redactor.address(each) if each[:1].isdigit() or ":" in each else each
        for each in item.shared
    )
    return (
        f"{found.last_seen_at:%Y-%m-%d} {redactor.text(found.title, 160)} "
        f"({found.signal_count} signals; shares {shares}); {how_it_ended(item)}"
    )


def earlier_lines(
    db: Session, incident: Incident, names: list[str], redactor: Redactor, now: datetime
) -> list[str]:
    """The heading and a line for each earlier incident, or nothing where there is none."""
    items = earlier(db, incident, names, now)
    if not items:
        return []
    return [EARLIER_HEADING, *(f"- {earlier_line(each, redactor)}" for each in items)]


def named_answers(db: Session, provider: str, names: Iterable[str]) -> list[IntelSubject]:
    """What a service kept of some names: the report it had on each, if it had one."""
    found = list(names)
    if not found:
        return []
    return list(
        db.scalars(
            select(IntelSubject).where(
                and_(
                    IntelSubject.provider == provider,
                    IntelSubject.kind == "domain",
                    IntelSubject.outcome == intel_store.REPORTED,
                    IntelSubject.subject.in_(found),
                )
            )
        )
    )
