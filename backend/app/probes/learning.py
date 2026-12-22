"""Learning the addresses that scan: what makes one a scanner, and which incidents are only it.

An internet-facing home network is probed all day by addresses that scan every address there is: a
search engine of open ports, researchers, botnets looking for a flaw to use. Each makes an alert,
and the alerts bury the few that are somebody actually trying to get in. What tells them apart is
not one alert but the address's *history*, which no single alert holds: the same address scanning
again on another day, scanning many ports at once, a neighbour in the same block doing so too, a
threat service that has seen it scan the whole internet, or an AI that read its incident and
called it a probe.

So AresGate keeps what it has learned of each address that scanned (``ProbeSource``), and judges it:

- ``scanner``: enough of the above, and nothing it has done was more than scanning.
- ``watching``: seen scanning, not yet enough to say.
- ``turned``: it scanned, and then went on to more: a flaw tried, what a break-in does, a link in a
  chain, a threat the owner or an AI called. Once it has, nothing it does is set aside again, and
  its incidents are ranked as the attacks they may be, until the owner says otherwise.
- ``loud``: the owner said to keep what it does loud.

An incident is a *known scanner's* (``Incident.scanner``) only when its address is a ``scanner``
and the incident itself is only scanning, so an address that is a scanner and then tries an exploit
has an incident that is not set aside, and sets its address off as ``turned``. A known scanner's
incident is as good as unsure (``app/incidents/attention.py``): it goes to the background, where
it is still listed and counted, and no AI is spent on it unless the owner chose to read everything.

Everything here is computed from the incidents already kept, so it is learned from what happened
and not from a list of addresses someone wrote down once.
"""

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import ColumnElement, and_, delete, distinct, func, or_, select, true, update
from sqlalchemy.orm import Session

from app.events.event import Severity
from app.incidents.episode import BRUTE_FORCE, SCAN, block_of_subject
from app.intel import greynoise
from app.intel import store as intel_store
from app.models import Incident, IntelSubject, ProbeSource, SystemInfo
from app.models.base import utcnow
from app.threats import calls, stages

WATCHING: Final = "watching"
SCANNER: Final = "scanner"
TURNED: Final = "turned"
LOUD: Final = "loud"
# What the owner can say of an address.
CALL_SCANNER: Final = "scanner"
CALL_LOUD: Final = "loud"

# What it takes for an address to be called a scanner: it touched this many different ports, or it
# scanned in this many incidents or on this many different days, or this many other addresses of
# its block are scanners too.
SWEEP_PORTS: Final = 10
REPEAT_SCANS: Final = 3
REPEAT_DAYS: Final = 2
NEIGHBOURS: Final = 3
# How sure an AI that read an incident has to be for what it said to count.
AI_QUIET_FROM: Final = 70
AI_LOUD_FROM: Final = 65
# How many addresses a pass looks at, and how far back it looks once everything has been looked at.
BATCH: Final = 500
RECENT: Final = timedelta(days=3)
# How long an address that was never more than seen is kept after it was last seen, and one that
# has been called a scanner or has turned.
WATCHING_KEEP: Final = timedelta(days=30)
SCANNER_KEEP: Final = timedelta(days=365)
# The fact kept once every incident there has ever been has been looked at.
BACKFILLED: Final = "probes_backfilled"
# The statuses an incident has while it is something someone has to look at.
ACTIVE: Final = ("open", "investigating")
# The most serious an incident can be and still be a scanner's: a critical one never is.
SERIOUS: Final = Severity.CRITICAL


@dataclass(frozen=True)
class Evidence:
    """What is known of one address, from its incidents and the services."""

    scans: int = 0
    days: int = 0
    ports: int = 0
    others: int = 0
    escalations: int = 0
    ai_quiet: int = 0
    internet_scanner: bool = False
    owner_call: str | None = None


@dataclass(frozen=True)
class Verdict:
    """What an address is judged to be, and why in words."""

    status: str
    reason: str


def _times(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def scanning_signs(evidence: Evidence, block: str | None, neighbours: int) -> list[str]:
    """The things about an address that say it scans at random, in words."""
    signs: list[str] = []
    if evidence.ports >= SWEEP_PORTS:
        signs.append(f"it tried {evidence.ports} different ports")
    if evidence.scans >= REPEAT_SCANS or evidence.days >= REPEAT_DAYS:
        signs.append(
            f"it has scanned in {_times(evidence.scans, 'incident')} on "
            f"{_times(evidence.days, 'different day')}"
        )
    if evidence.internet_scanner:
        signs.append("GreyNoise has seen it scanning the whole internet")
    if evidence.ai_quiet:
        signs.append("an AI that read one of its incidents called it a probe")
    if neighbours >= NEIGHBOURS and block is not None:
        signs.append(f"{neighbours} other addresses of {block} are scanners too")
    return signs


def judge(evidence: Evidence, block: str | None, neighbours: int, before: str | None) -> Verdict:
    """What an address is: the owner's word first, then whether it has gone beyond scanning (which
    stays so until the owner says otherwise), then whether it is a scanner, and else that it is
    being watched. ``before`` is its status the last time, since having turned doesn't wear off."""
    if evidence.owner_call == CALL_LOUD:
        return Verdict(LOUD, "You said to keep what it does loud, whatever it has done before.")
    if evidence.owner_call == CALL_SCANNER:
        return Verdict(
            SCANNER,
            "You said it is a scanner. Anything it does beyond scanning is still shown to you.",
        )
    if evidence.escalations or before == TURNED:
        return Verdict(
            TURNED,
            f"It scanned in {_times(evidence.scans, 'incident')} and then went beyond scanning: "
            f"{_times(evidence.escalations, 'incident')} tried a flaw, did what a break-in does, "
            "was part of a chain or was called a threat. What it does stays loud.",
        )
    signs = scanning_signs(evidence, block, neighbours)
    if evidence.scans and signs:
        return Verdict(
            SCANNER, f"A scanner: {'; '.join(signs)}. Nothing it did was more than scanning."
        )
    return Verdict(
        WATCHING,
        f"Seen scanning in {_times(evidence.scans, 'incident')} on "
        f"{_times(evidence.days, 'day')} and {_times(evidence.ports, 'port')}: "
        "not enough yet to call it a scanner.",
    )


# -- what an incident is, as SQL


def _ai_reading(kinds: Iterable[str], floor: int) -> ColumnElement[bool]:
    """An AI read this incident itself (not its family) and called it one of these, sure enough."""
    return and_(
        Incident.ai_basis == calls.READING,
        Incident.ai_class.in_(list(kinds)),
        func.coalesce(Incident.ai_confidence, 0) >= floor,
    )


def escalated() -> ColumnElement[bool]:
    """An incident that is more than scanning: it tried a flaw or did what a break-in does, it is a
    step of a chain, the owner called it a threat, or an AI that read it said it is an attack."""
    return or_(
        Incident.stages.overlap([stages.ACCESS, stages.FOOTHOLD]),
        Incident.chain_id.is_not(None),
        Incident.verdict.is_not_distinct_from("threat"),
        _ai_reading(calls.LOUD, AI_LOUD_FROM),
    )


def scan_only() -> ColumnElement[bool]:
    """An incident that is only scanning: scans, no guessing of passwords, and nothing in
    ``escalated``."""
    return and_(
        Incident.activities.contains([SCAN]),
        ~Incident.activities.contains([BRUTE_FORCE]),
        ~escalated(),
    )


def known_scanner() -> ColumnElement[bool]:
    """An incident that is a known scanner's: its address is a scanner, it is only scanning, and it
    is not critical."""
    return and_(
        Incident.subject.in_(select(ProbeSource.address).where(ProbeSource.status == SCANNER)),
        scan_only(),
        Incident.severity < SERIOUS,
    )


def turned_source() -> ColumnElement[bool]:
    """An incident whose address scanned before and then went on to more."""
    return Incident.subject.in_(select(ProbeSource.address).where(ProbeSource.status == TURNED))


# -- what is learned


def _candidates(db: Session, now: datetime, everything: bool) -> list[str]:
    """The addresses whose incidents have changed since they were last worked out, or that have
    never been: oldest change first. Only addresses on the internet that scanned, or are known."""
    query = (
        select(Incident.subject)
        .outerjoin(ProbeSource, ProbeSource.address == Incident.subject)
        .where(
            Incident.block.is_not(None),
            or_(Incident.activities.contains([SCAN]), ProbeSource.address.is_not(None)),
        )
        .group_by(Incident.subject, ProbeSource.learned_at)
        .having(
            or_(
                ProbeSource.learned_at.is_(None),
                func.max(Incident.updated_at) > ProbeSource.learned_at,
            )
        )
        .order_by(func.max(Incident.updated_at))
        .limit(BATCH)
    )
    if not everything:
        query = query.where(Incident.last_seen_at >= now - RECENT)
    return list(db.scalars(query))


@dataclass(frozen=True)
class Seen:
    """What the incidents of one address add up to now."""

    block: str | None
    first: datetime
    last: datetime
    signals: int
    scans: int
    days: int
    ports: int
    others: int
    escalations: int
    escalated_at: datetime | None
    ai_quiet: int


def _seen(db: Session, subjects: Collection[str]) -> dict[str, Seen]:
    """What the incidents of some addresses add up to now."""
    only = scan_only()
    wild = escalated()
    ports = func.unnest(Incident.ports).table_valued("port").render_derived().lateral()
    swept = dict(
        db.execute(
            select(Incident.subject, func.count(distinct(ports.c.port)))
            .select_from(Incident)
            .join(ports, true())
            .where(Incident.subject.in_(subjects), only)
            .group_by(Incident.subject)
        ).all()
    )
    rows = db.execute(
        select(
            Incident.subject,
            func.max(Incident.block),
            func.min(Incident.first_seen_at),
            func.max(Incident.last_seen_at),
            func.coalesce(func.sum(Incident.signal_count).filter(only), 0),
            func.count().filter(only),
            func.count(distinct(func.date_trunc("day", Incident.first_seen_at))).filter(only),
            func.count().filter(~only),
            func.count().filter(wild),
            func.max(Incident.last_seen_at).filter(wild),
            func.count().filter(_ai_reading(calls.QUIET, AI_QUIET_FROM)),
        )
        .where(Incident.subject.in_(subjects))
        .group_by(Incident.subject)
    )
    return {
        subject: Seen(
            block,
            first,
            last,
            int(signals),
            scans,
            days,
            swept.get(subject, 0),
            others,
            wilds,
            at,
            quiet,
        )
        for subject, block, first, last, signals, scans, days, others, wilds, at, quiet in rows
    }


def _internet_scanners(db: Session, subjects: Collection[str]) -> set[str]:
    """The addresses GreyNoise has reported as scanning the whole internet: it has a report, and
    the report doesn't say the address is a common business service."""
    rows = db.scalars(
        select(IntelSubject).where(
            IntelSubject.provider == greynoise.PROVIDER,
            IntelSubject.kind == intel_store.IP,
            IntelSubject.outcome == intel_store.REPORTED,
            IntelSubject.subject.in_(subjects),
        )
    )
    return {
        row.subject
        for row in rows
        if all(detail["label"] != greynoise.BUSINESS for detail in row.details)
    }


def _scanners_in(db: Session, blocks: Collection[str]) -> dict[str, int]:
    """How many addresses of each block are scanners."""
    if not blocks:
        return {}
    rows = db.execute(
        select(ProbeSource.block, func.count())
        .where(ProbeSource.status == SCANNER, ProbeSource.block.in_(list(blocks)))
        .group_by(ProbeSource.block)
    )
    return {block: count for block, count in rows if block is not None}


def new_source(
    subject: str, block: str | None, first: datetime, last: datetime, now: datetime
) -> ProbeSource:
    """A row for an address that has none, with nothing counted yet."""
    return ProbeSource(
        address=subject,
        block=block,
        status=WATCHING,
        reason="",
        first_seen_at=first,
        last_seen_at=last,
        scans=0,
        days=0,
        ports=0,
        signals=0,
        others=0,
        escalations=0,
        ai_quiet=0,
        internet_scanner=False,
        learned_at=now,
        status_changed_at=now,
    )


def _absorb(row: ProbeSource, seen: Seen, internet: bool) -> None:
    """Adds what the incidents say now to what the row knew: incidents are deleted as they age,
    and an address that was seen doing something has still done it."""
    row.block = seen.block or row.block
    row.first_seen_at = min(row.first_seen_at, seen.first)
    row.last_seen_at = max(row.last_seen_at, seen.last)
    row.signals = max(row.signals, seen.signals)
    row.scans = max(row.scans, seen.scans)
    row.days = max(row.days, seen.days)
    row.ports = max(row.ports, seen.ports)
    row.others = max(row.others, seen.others)
    row.escalations = max(row.escalations, seen.escalations)
    row.ai_quiet = max(row.ai_quiet, seen.ai_quiet)
    row.internet_scanner = row.internet_scanner or internet
    if seen.escalated_at and (row.escalated_at is None or seen.escalated_at > row.escalated_at):
        row.escalated_at = seen.escalated_at


def _evidence_of(row: ProbeSource) -> Evidence:
    return Evidence(
        row.scans,
        row.days,
        row.ports,
        row.others,
        row.escalations,
        row.ai_quiet,
        row.internet_scanner,
        row.owner_call,
    )


def learn(db: Session, now: datetime | None = None) -> set[str]:
    """Works out what is known of the addresses whose incidents have changed, and returns the
    addresses whose status changed (for ``refresh``). The first runs go through every incident
    there is, a batch at a time. The caller commits."""
    now = now or utcnow()
    backfilled = db.get(SystemInfo, BACKFILLED) is not None
    subjects = _candidates(db, now, everything=not backfilled)
    if not backfilled and len(subjects) < BATCH:
        db.add(SystemInfo(key=BACKFILLED, value=now.isoformat()))
    return relearn(db, subjects, now) if subjects else set()


def relearn(db: Session, subjects: Collection[str], now: datetime | None = None) -> set[str]:
    """Works out what is known of these addresses, whether or not their incidents changed, and
    returns those whose status changed."""
    now = now or utcnow()
    seen = _seen(db, subjects)
    kept = {
        row.address: row
        for row in db.scalars(select(ProbeSource).where(ProbeSource.address.in_(subjects)))
    }
    internet = _internet_scanners(db, subjects)
    scanners = _scanners_in(db, {item.block for item in seen.values() if item.block})
    changed: set[str] = set()
    for subject in subjects:
        row = kept.get(subject)
        found = seen.get(subject)
        if found is not None:
            if row is None:
                row = kept[subject] = new_source(subject, found.block, found.first, found.last, now)
                db.add(row)
            _absorb(row, found, subject in internet)
        if row is None:
            continue
        neighbours = scanners.get(row.block or "", 0) - (row.status == SCANNER)
        verdict = judge(_evidence_of(row), row.block, neighbours, row.status)
        row.reason = verdict.reason
        row.learned_at = now
        if row.status != verdict.status:
            row.status = verdict.status
            row.status_changed_at = now
            changed.add(subject)
    db.flush()
    return changed


def set_call(
    db: Session, address: str, call: str | None, now: datetime | None = None
) -> ProbeSource | None:
    """Records the owner's word on an address (or takes it back with None) and works the address
    out again. Returns its row, or None for an address nothing is known of and no word is given. A
    row is made for an address that was never seen: the owner may know it from elsewhere. The
    caller commits."""
    now = now or utcnow()
    row = db.get(ProbeSource, address)
    if row is None and call is None:
        return None
    if row is None:
        row = new_source(address, block_of_subject(address), now, now, now)
        db.add(row)
    row.owner_call = call
    row.owner_call_at = now if call else None
    db.flush()
    relearn(db, [address], now)
    return row


def prune(db: Session, now: datetime) -> int:
    """Forgets the addresses that were only watched and haven't been seen for a month, and the
    scanners that haven't for a year. An address the owner said something of is kept."""
    gone = delete(ProbeSource).where(
        ProbeSource.owner_call.is_(None),
        or_(
            and_(ProbeSource.status == WATCHING, ProbeSource.last_seen_at < now - WATCHING_KEEP),
            and_(
                ProbeSource.status.in_((SCANNER, TURNED)),
                ProbeSource.last_seen_at < now - SCANNER_KEEP,
            ),
        ),
    )
    return db.connection().execute(gone).rowcount


def refresh(db: Session, subjects: Collection[str] = ()) -> int:
    """Says which incidents are a known scanner's: the ones that are going on, and every incident
    of the given addresses (whose status just changed). An address that has attacked before, or
    that the owner said to keep loud, is never one that only knocks (``app/incidents/door.py``).
    Returns how many changed. The caller commits."""
    found = known_scanner()
    scope = Incident.status.in_(ACTIVE)
    if subjects:
        scope = or_(scope, Incident.subject.in_(list(subjects)))
    db.flush()
    # Not a change an incident's own ``updated_at`` should show.
    changed = update(Incident).where(scope, Incident.scanner.is_distinct_from(found))
    marked = (
        db.connection()
        .execute(changed.values(scanner=found, updated_at=Incident.updated_at))
        .rowcount
    )
    loud = select(ProbeSource.address).where(ProbeSource.status.in_((TURNED, LOUD)))
    louder = update(Incident).where(scope, Incident.knocking.is_(True), Incident.subject.in_(loud))
    return (
        marked
        + db.connection()
        .execute(louder.values(knocking=False, updated_at=Incident.updated_at))
        .rowcount
    )


def sources_for(db: Session, subjects: Iterable[str]) -> dict[str, ProbeSource]:
    """What is learned of some addresses, for those it has anything of."""
    wanted = set(subjects)
    if not wanted:
        return {}
    return {
        row.address: row
        for row in db.scalars(select(ProbeSource).where(ProbeSource.address.in_(wanted)))
    }


def pass_once(db: Session, now: datetime) -> int:
    """One pass of the worker: learns, forgets and says which incidents it changed. Returns how
    many incidents changed. The caller commits."""
    changed = learn(db, now)
    prune(db, now)
    return refresh(db, changed)
