"""Which subject the next lookup is about: an internet address, a domain or a web address that a
recent incident involved, and that has no answer kept yet. Once every such subject has one, the
allowance goes to keeping the answers up to date: the subject whose answer stopped being fresh
longest ago is asked about again.

The addresses are those the incidents name. The domains and web addresses are those the programs
read on the wire in an incident's alerts: the name a TLS client asked for, a name that was looked
up and a web request sent without encryption. A web address is asked about without its query, which
is where a request carries what is private, and without a fragment.
"""

import ipaddress
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import cast
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.intel import store, subjects
from app.intel.subjects import Subject
from app.models import Incident, IncidentSignal, IntelLookup, IntelSubject, Interface

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# Incidents seen this recently are worth asking about: an older one is no longer happening.
RECENT = timedelta(days=7)
# How soon an address whose lookup failed, or was cut short, is asked about again.
RETRY = timedelta(hours=1)
# How many incidents are looked through, most recent first.
INCIDENTS = 200
# How many of those incidents' signals are read for the names they carry, most recent first, and
# how many domains and web addresses are asked about out of them.
SIGNALS = 2000
NAMES = 200
KINDS = frozenset({"ip", "domain", "url"})


def own_networks(db: Session) -> tuple[Network, ...]:
    """The home's own addresses on the internet: the networks of its interfaces on the internet
    side. An address in one of them is never sent to a service, since that would tell the service
    where the home is."""
    found: list[Network] = []
    for networks in db.scalars(select(Interface.networks).where(Interface.role == "internet")):
        for text in networks or []:
            try:
                found.append(ipaddress.ip_network(str(text), strict=False))
            except ValueError:
                continue
    return tuple(found)


def sendable(address: Address, own: tuple[Network, ...]) -> bool:
    """Whether an address may be sent to a service: it is on the internet, and it isn't the home's
    own."""
    if not address.is_global:
        return False
    return not any(address in network for network in own if network.version == address.version)


def _recent(db: Session, now: datetime) -> list[tuple[int, list[Address]]]:
    """The incidents seen within ``RECENT``, most recent first, with the addresses of each."""
    rows = db.execute(
        select(Incident.id, Incident.addresses)
        .where(Incident.last_seen_at >= now - RECENT)
        .order_by(Incident.last_seen_at.desc())
        .limit(INCIDENTS)
    )
    return [(found, list(addresses)) for found, addresses in rows]


def _wanted_addresses(
    recent: Iterable[tuple[int, list[Address]]], own: tuple[Network, ...], *, ipv4_only: bool
) -> list[Subject]:
    # Each address once, in the order the incidents first name it.
    ordered = dict.fromkeys(address for _, group in recent for address in group)
    return [
        subjects.of_address(address)
        for address in ordered
        if sendable(address, own) and (address.version == 4 or not ipv4_only)
    ]


def _member(found: object, *keys: str) -> str | None:
    """The text at a path of members in what a program's evidence holds, or None where any of it is
    missing or of another type: evidence is somebody else's data."""
    for key in keys:
        if not isinstance(found, dict):
            return None
        found = cast("dict[str, object]", found).get(key)
    return found if isinstance(found, str) else None


def _named(wire: object) -> list[str]:
    """What an alert's wire evidence names that can be looked up: the name a client asked for in a
    TLS handshake, a name that was looked up, and the host and path of a web request."""
    found = [_member(wire, "certificate", "sni"), _member(wire, "lookup", "name")]
    host = _member(wire, "request", "host")
    if host is not None:
        found.append(host)
        # Only the path is kept of what was asked for: the query is where a request carries what is
        # private, such as a token.
        route = urlsplit(_member(wire, "request", "url") or "").path
        found.append(f"http://{host}{route if route.startswith('/') else '/'}")
    return [text for text in found if text is not None]


def _wanted_names(db: Session, incident_ids: list[int], kinds: frozenset[str]) -> list[Subject]:
    """The domains and web addresses in the wire evidence of the incidents, the most recent alerts
    first, each once, and only those that may be sent to a service."""
    if not incident_ids or kinds.isdisjoint({"domain", "url"}):
        return []
    wires = db.scalars(
        select(IncidentSignal.evidence["wire"])
        .where(
            IncidentSignal.incident_id.in_(incident_ids),
            IncidentSignal.evidence["wire"].is_not(None),
        )
        .order_by(IncidentSignal.occurred_at.desc())
        .limit(SIGNALS)
    )
    found: dict[tuple[str, str], Subject] = {}
    for wire in wires:
        for text in _named(wire):
            try:
                subject = subjects.parse(text)
            except subjects.Refusal:
                continue
            # An address is asked about as the incident's, so a name that is one is left out here.
            if subject.kind in kinds and subject.kind != "ip":
                found.setdefault((subject.kind, subject.key), subject)
    return list(found.values())[:NAMES]


def _asked(db: Session, provider: str, now: datetime) -> set[tuple[str, str]]:
    """The subjects the service was asked about within ``RETRY``, as (kind, address or name). A web
    address is kept with its host only, so that is what stands for it."""
    asked: set[tuple[str, str]] = set()
    rows = db.execute(
        select(IntelLookup.kind, IntelLookup.address, IntelLookup.subject).where(
            IntelLookup.provider == provider, IntelLookup.requested_at >= now - RETRY
        )
    )
    for kind, address, name in rows:
        text = str(address) if address is not None else name
        if text is not None:
            asked.add((kind, text))
    return asked


def next_subject(
    db: Session,
    provider: str,
    now: datetime,
    *,
    ipv4_only: bool = False,
    kinds: frozenset[str] = KINDS,
) -> Subject | None:
    """The subject to ask about next, or None if there is none to ask about. One with no answer
    kept comes first: the addresses, most recent incident's first, then the domains, then the web
    addresses. After those, the subject whose answer stopped being fresh longest ago. One asked
    about within ``RETRY`` waits, whatever came of it, so a lookup that failed or was cut short
    isn't repeated at once. A service that only takes IPv4 addresses is never given another kind
    (``ipv4_only``), and only the kinds it answers about are chosen from (``kinds``)."""
    recent = _recent(db, now)
    wanted: list[Subject] = []
    if "ip" in kinds:
        wanted = _wanted_addresses(recent, own_networks(db), ipv4_only=ipv4_only)
    wanted += _wanted_names(db, [found for found, _ in recent], kinds)
    asked = _asked(db, provider, now)
    wanted = [subject for subject in wanted if (subject.kind, subject.host) not in asked]
    if not wanted:
        return None
    answers = {
        (row.kind, row.subject): row
        for row in db.scalars(
            select(IntelSubject).where(
                IntelSubject.provider == provider,
                IntelSubject.subject.in_([subject.key for subject in wanted]),
            )
        )
    }
    stale: list[tuple[datetime, Subject]] = []
    for subject in wanted:
        answer = answers.get((subject.kind, subject.key))
        if answer is None:
            return subject
        until = store.fresh_until(answer)
        if until <= now:
            stale.append((until, subject))
    return min(stale, key=lambda found: found[0])[1] if stale else None
