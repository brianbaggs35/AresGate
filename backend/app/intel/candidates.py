"""Which subject the next lookup is about: an internet address, a domain or a web address that
recent activity involved, and that has no answer kept yet or one that is no longer fresh.

The addresses are those the incidents name. The domains and web addresses are those the programs
read on the wire: in an incident's alerts, the name a TLS client asked for, a name that was looked
up and a web request sent without encryption; and the names ntopng gives the far end of the
connections it finds suspicious. A web address is asked about without its query, which is where a
request carries what is private, and without a fragment.

The lookups take turns, so that no kind waits for another to run out: a home's firewall meets new
addresses all day, and its names would never be asked about if the addresses always came first. A
new address, a new domain, a new web address and the answer that has been out of date longest each
have a turn, in that order, and a turn with nothing to ask goes to the next.
"""

import ipaddress
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, cast
from urllib.parse import urlsplit

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.intel import store, subjects
from app.intel.subjects import Subject
from app.models import Event, Incident, IncidentSignal, IntelLookup, IntelSubject, Interface

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# Activity seen this recently is worth asking about: what is older is no longer happening.
RECENT = timedelta(days=7)
# How soon an address whose lookup failed, or was cut short, is asked about again.
RETRY = timedelta(hours=1)
# How many incidents are looked through for addresses, most recent first.
INCIDENTS = 200
# How many signals, and how many of ntopng's flows, are read for the names they carry, most recent
# first, and how many domains and how many web addresses are asked about out of them.
SIGNALS = 2000
FLOWS = 2000
NAMES = 200
KINDS = frozenset({"ip", "domain", "url"})
# The turn of the answers that are out of date, beside the kinds' turns for what is new.
REFRESH: Final = "refresh"
TURNS: Final = ("ip", "domain", "url", REFRESH)


@dataclass(frozen=True)
class Turn:
    """What to ask about, and whose turn it was: a kind, or ``REFRESH``."""

    whose: str
    subject: Subject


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


def _said(wire: object) -> list[str | None]:
    """What an alert's wire evidence names: the name a client asked for in a TLS handshake, a name
    that was looked up, and the host and path of a web request."""
    found = [_member(wire, "certificate", "sni"), _member(wire, "lookup", "name")]
    host = _member(wire, "request", "host")
    if host is not None:
        found.append(host)
        # Only the path is kept of what was asked for: the query is where a request carries what is
        # private, such as a token.
        route = urlsplit(_member(wire, "request", "url") or "").path
        found.append(f"http://{host}{route if route.startswith('/') else '/'}")
    return found


def _far_name(end: object, address_key: str, own: tuple[Network, ...]) -> str | None:
    """The name of one end of a connection, if that end is on the internet: what the home's own
    devices are called stays at home."""
    try:
        address = ipaddress.ip_address(_member(end, address_key) or "")
    except ValueError:
        return None
    return _member(end, "name") if sendable(address, own) else None


def _looked_up(indicators: object) -> list[str | None]:
    """The names among what a program's alert pointed at that are names of the traffic itself: one
    that was looked up, or asked for in a handshake. Its host names are left out, since they can be
    those of the home's own devices."""
    listed = cast("list[object]", indicators) if isinstance(indicators, list) else []
    return [_member(each, "value") for each in listed if _member(each, "kind") in ("dns", "sni")]


def _in_signals(db: Session, now: datetime, own: tuple[Network, ...]) -> Iterator[str | None]:
    """The names in the evidence of recent incidents' alerts, the most recent alerts first."""
    wire, flow = IncidentSignal.evidence["wire"], IncidentSignal.evidence["flow"]
    rows = db.execute(
        select(wire, flow, IncidentSignal.evidence["indicators"])
        .join(Incident, Incident.id == IncidentSignal.incident_id)
        .where(Incident.last_seen_at >= now - RECENT, or_(wire.is_not(None), flow.is_not(None)))
        .order_by(IncidentSignal.occurred_at.desc())
        .limit(SIGNALS)
    )
    for said, between, indicators in rows:
        yield from _said(said)
        if isinstance(between, dict):
            ends = cast("dict[str, object]", between)
            yield _far_name(ends.get("client"), "address", own)
            yield _far_name(ends.get("server"), "address", own)
        yield from _looked_up(indicators)


def _in_flows(db: Session, now: datetime, own: tuple[Network, ...]) -> Iterator[str | None]:
    """The names ntopng gave the far ends of the flows it found suspicious, the newest first."""
    rows = db.execute(
        select(Event.raw["client"], Event.raw["server"])
        .where(Event.source == "ntopng", Event.kind == "flow", Event.occurred_at >= now - RECENT)
        .order_by(Event.occurred_at.desc())
        .limit(FLOWS)
    )
    for client, server in rows:
        yield _far_name(client, "ip", own)
        yield _far_name(server, "ip", own)


def _wanted_names(
    db: Session, now: datetime, own: tuple[Network, ...], kinds: frozenset[str]
) -> list[Subject]:
    """The domains and web addresses to know about, those of alerts first, each once, and only
    those that may be sent to a service."""
    if kinds.isdisjoint({"domain", "url"}):
        return []
    found: dict[str, dict[str, Subject]] = {"domain": {}, "url": {}}
    for source in (_in_signals, _in_flows):
        for text in source(db, now, own):
            try:
                subject = subjects.parse(text or "")
            except subjects.Refusal:
                continue
            # An address is asked about as the incident's, so a name that is one is left out here.
            if subject.kind in kinds and subject.kind != "ip":
                found[subject.kind].setdefault(subject.key, subject)
    return [subject for named in found.values() for subject in list(named.values())[:NAMES]]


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


def next_turn(
    db: Session,
    provider: str,
    now: datetime,
    *,
    ipv4_only: bool = False,
    kinds: frozenset[str] = KINDS,
    after: str | None = None,
) -> Turn | None:
    """What to ask about next, or None if there is nothing to ask about. ``after`` is whose turn
    the last lookup was, so the one that follows it goes first: of each kind the subject with no
    answer kept that was involved most recently, and for ``REFRESH`` the subject whose answer
    stopped being fresh longest ago. One asked about within ``RETRY`` waits, whatever came of it,
    so a lookup that failed or was cut short isn't repeated at once. A service that only takes
    IPv4 addresses is never given another kind (``ipv4_only``), and only the kinds it answers
    about are chosen from (``kinds``)."""
    own = own_networks(db)
    wanted: list[Subject] = []
    if "ip" in kinds:
        wanted = _wanted_addresses(_recent(db, now), own, ipv4_only=ipv4_only)
    wanted += _wanted_names(db, now, own, kinds)
    asked = _asked(db, provider, now)
    wanted = [subject for subject in wanted if (subject.kind, subject.host) not in asked]
    answers = {
        (row.kind, row.subject): row
        for row in db.scalars(
            select(IntelSubject).where(
                IntelSubject.provider == provider,
                IntelSubject.subject.in_([subject.key for subject in wanted]),
            )
        )
    }
    ready: dict[str, Subject] = {}
    stale: list[tuple[datetime, Subject]] = []
    for subject in wanted:
        answer = answers.get((subject.kind, subject.key))
        if answer is None:
            ready.setdefault(subject.kind, subject)
        elif (until := store.fresh_until(answer)) <= now:
            stale.append((until, subject))
    if stale:
        ready[REFRESH] = min(stale, key=lambda found: found[0])[1]
    start = TURNS.index(after) + 1 if after in TURNS else 0
    for turn in TURNS[start:] + TURNS[:start]:
        if turn in ready:
            return Turn(turn, ready[turn])
    return None
