"""Correlation: turning the events the integrations stored into incidents.

Each run reads the signals that arrived since the last one and gives each to the incident it
belongs to, or starts one. A signal belongs to the incident about the same subject (see
``subject.py``) that is still going: not resolved, and not longer than a gap since its last
signal. The program that saw it doesn't matter, which is the point: Suricata's alert, Wazuh's
log line, the firewall's block and CrowdSec's ban of one address are one incident, and each
program that agrees makes it more certain (see ``rules.py``).

A scan or a brute force also joins the incident that a neighbouring address of the same block
began, and an incident is not longer than a day, so what one bot does in an afternoon is one
incident, however many addresses and waves it takes, and tomorrow's is another (see
``episode.py``). Incidents that turn out to be one episode, such as ones from before this was
known, are merged.

What is a signal is deliberately narrow. Alerts and bans of at least low severity are; the
firewall's blocks are not, because the internet knocks all day and a block says the firewall
worked. Nothing here needs the analyst, which reads and extends incidents later.

The owner's verdicts (see ``verdicts.py``) are applied as each signal joins. One they have called
not suspicious or low priority is kept in the timeline and counted, but leaves everything the
incident says about itself to the signals that are not. So is one that their noise filters set
aside (see ``filters.py``), when no verdict is about it: a verdict outranks a filter.
``reapply`` does it again for the incidents that are not over after a verdict or a filter is
given, changed or taken back.
"""

import json
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.orm import Session, defer

from app.events.event import Severity
from app.incidents import door, episode, evidence, filters, rules, verdicts
from app.incidents.filters import Filters
from app.incidents.subject import Address, Signal, addresses_of, subject_of
from app.models import Event, Incident, IncidentSignal, SystemInfo, VerdictRule
from app.threats import families, importance, stages

# The kinds of event that can be part of an incident, and how serious one has to be.
KINDS: Final = ("alert", "decision")
MIN_SEVERITY: Final = Severity.LOW
# An incident that has been quiet this long is over, and the next signal about the same subject
# starts another: a scan on Monday and another on Friday are two. A scan is over sooner, a day
# of it is as long as an incident goes (see ``episode.py``).
GAP: Final = episode.DEFAULT_GAP
# An event is read once it has been stored this long, so one that was written by a slow run
# can't be passed over by a run that began after it in time but numbered before it.
SETTLE: Final = timedelta(seconds=30)
# How far back an event may have happened and still be read, which is also how far back the
# first run looks.
LOOKBACK: Final = timedelta(hours=24)
# How many events one run reads: a run that reads this many has more to do.
BATCH: Final = 1000
# How many incidents are judged again together: their signals are read in one query and written
# in one flush, which is much faster than one of each per incident.
REAPPLY_CHUNK: Final = 100
# How many signals an incident lists. More are counted, and still change its severity, its
# programs and its end.
MAX_SIGNALS: Final = 1000
MAX_ADDRESSES: Final = 50

# The id of the last event that was read, so the next run begins after it.
CURSOR: Final = "incidents.cursor"
# Held while a run is under way, so that two never are; the same lock key as the partitions'
# (0x41524553) with its last digit changed.
LOCK: Final = 0x41524554
# The first alerts an interface sends from ntopng are a catch-up: ntopng raised them before
# AresGate read that interface, and the collector reads their first half hour at once. They file
# as one incident for the interface, which says how many alerts it folded in, and not one for each
# address they are about. An interface the engine has read alerts of before has none (see
# ``_read_before``). Where each interface's catch-up began is kept under CATCH_UP_KEY.
CATCH_UP: Final = timedelta(minutes=30)
CATCH_UP_SOURCE: Final = "ntopng"
CATCH_UP_PREFIX: Final = "catch-up:"
CATCH_UP_KEY: Final = "incidents.catch_up"


@dataclass(frozen=True)
class Result:
    """What a run did."""

    events: int = 0
    created: int = 0
    updated: int = 0
    # Incidents that were one episode and were merged into one.
    merged: int = 0
    # There were more waiting than one run reads.
    behind: bool = False
    # Another run had the lock.
    skipped: bool = False


def _cursor(db: Session) -> int:
    row = db.get(SystemInfo, CURSOR)
    return int(row.value) if row else 0


def _move_cursor(db: Session, event_id: int) -> None:
    row = db.get(SystemInfo, CURSOR)
    if row is None:
        db.add(SystemInfo(key=CURSOR, value=str(event_id)))
    else:
        row.value = str(event_id)


def _read_before(db: Session, iface: str, cursor: int) -> bool:
    """Whether the engine has read an alert of that interface before: one stored up to the cursor.
    A first run has read none."""
    if cursor == 0:
        return False
    found = db.scalar(
        select(Event.id)
        .where(
            Event.id <= cursor,
            Event.source == CATCH_UP_SOURCE,
            Event.iface == iface,
            Event.kind.in_(KINDS),
            Event.severity >= MIN_SEVERITY,
        )
        .limit(1)
    )
    return found is not None


def _catch_up_starts(db: Session, events: Sequence[Event], cursor: int) -> dict[str, datetime]:
    """Where the catch-up of each interface began, for those that have one. An interface that no
    run has read an alert of yet begins at the first of its alerts stored in this run, and that is
    kept, so that the runs after it read the same half hour. One that the engine has read before
    is kept as None, so that it is not looked at again."""
    row = db.get(SystemInfo, CATCH_UP_KEY)
    recorded: dict[str, str | None] = json.loads(row.value) if row else {}
    unread: dict[str, datetime] = {}
    for event in events:
        if event.source == CATCH_UP_SOURCE and event.iface and event.iface not in recorded:
            earliest = unread.get(event.iface, event.received_at)
            unread[event.iface] = min(earliest, event.received_at)
    if unread:
        recorded.update(
            {
                iface: None if _read_before(db, iface, cursor) else began.isoformat()
                for iface, began in unread.items()
            }
        )
        if row is None:
            db.add(SystemInfo(key=CATCH_UP_KEY, value=json.dumps(recorded)))
        else:
            row.value = json.dumps(recorded)
    return {
        iface: datetime.fromisoformat(began)
        for iface, began in recorded.items()
        if began is not None
    }


def _catch_up_of(event: Event, starts: Mapping[str, datetime]) -> str | None:
    """The subject of an alert that is part of its interface's catch-up, or none if it is not."""
    if event.source != CATCH_UP_SOURCE or event.iface is None:
        return None
    began = starts.get(event.iface)
    if began is None or event.received_at >= began + CATCH_UP:
        return None
    return f"{CATCH_UP_PREFIX}{event.iface}"


def _place(
    db: Session, event: Event, starts: Mapping[str, datetime], gaps: episode.Gaps
) -> tuple[Incident, bool]:
    """The incident a stored event is filed under, started if none is going, and whether it was."""
    catch_up = _catch_up_of(event, starts)
    if catch_up is not None:
        incident = _current(db, catch_up, None, None, event.occurred_at, gaps)
        if incident is None:
            return _start(db, event, catch_up), True
        return incident, False
    subject = subject_of(event)
    incident = _current(
        db,
        subject,
        episode.block_of_subject(subject),
        episode.activity_of(event),
        event.occurred_at,
        gaps,
    )
    if incident is None:
        return _start(db, event, subject), True
    return incident, False


def _going(when: datetime, activity: str | None, gaps: episode.Gaps) -> ColumnElement[bool]:
    """Incidents a signal at that time can still join: not resolved, not quiet for longer than the
    gap for its activity, and not already a day long."""
    gap = gaps.of(activity)
    return and_(
        Incident.status != "resolved",
        Incident.last_seen_at >= when - gap,
        Incident.first_seen_at <= when + gap,
        Incident.first_seen_at > when - episode.MAX_SPAN,
    )


def _current(
    db: Session,
    subject: str,
    block: str | None,
    activity: str | None,
    when: datetime,
    gaps: episode.Gaps,
) -> Incident | None:
    """The incident that a signal at that time belongs to: the one about the same subject that is
    still going, or failing that, one that an address of the same block began, for a scan or a
    brute force: botnets rent addresses next to each other."""
    going = _going(when, activity, gaps)
    same = db.scalars(
        select(Incident)
        .where(Incident.subject == subject, going)
        .order_by(Incident.last_seen_at.desc())
        .limit(1)
    ).first()
    if same is not None or block is None or activity not in episode.GROUPED:
        return same
    return db.scalars(
        select(Incident)
        .where(Incident.block == block, Incident.activities.contains([activity]), going)
        .order_by(Incident.last_seen_at.desc())
        .limit(1)
    ).first()


def _describe(incident: Incident, first: Signal) -> None:
    """Starts what an incident says about itself over, from the signal that opens it."""
    incident.severity = first.severity
    incident.top_source = first.source
    incident.top_summary = first.signature or first.summary
    incident.sources = []
    incident.addresses = []
    incident.activities = []
    incident.ports = []
    incident.stages = []
    incident.banned = False
    incident.knocking = True


def _start(db: Session, event: Event, subject: str) -> Incident:
    incident = Incident(
        subject=subject,
        title=subject,
        confidence=0,
        first_seen_at=event.occurred_at,
        last_seen_at=event.occurred_at,
        signal_count=0,
        verdict_counts={},
        filtered_count=0,
        duplicate_count=0,
        stages=[],
        block=episode.block_of_subject(subject),
        waves=0,
    )
    _describe(incident, event)
    db.add(incident)
    # Its id is needed for its signals.
    db.flush()
    return incident


def _decide(
    signal: Signal, verdict_rules: Sequence[VerdictRule], noise: Filters
) -> tuple[VerdictRule | None, str | None]:
    """What the owner has said of a signal: the verdict rule that is about it or, if none is, the
    noise filter that sets it aside. Never both: a verdict outranks a filter."""
    rule = verdicts.judge(signal, verdict_rules)
    return rule, None if rule else filters.judge(signal, noise)


def _join(
    db: Session,
    incident: Incident,
    event: Event,
    verdict_rules: Sequence[VerdictRule],
    noise: Filters,
) -> None:
    """Adds a signal to an incident, and what it changes in the summary."""
    previous = incident.last_seen_at if incident.signal_count else None
    rule, filtered_by = _decide(event, verdict_rules, noise)
    verdict = rule.verdict if rule else None
    duplicate = event.twin_of is not None
    if incident.signal_count < MAX_SIGNALS:
        db.add(
            IncidentSignal(
                incident_id=incident.id,
                event_id=event.id,
                occurred_at=event.occurred_at,
                source=event.source,
                kind=event.kind,
                severity=event.severity,
                summary=event.summary,
                signature=event.signature,
                src_address=event.src_address,
                src_port=event.src_port,
                dst_address=event.dst_address,
                dst_port=event.dst_port,
                protocol=event.protocol,
                verdict=verdict,
                verdict_rule_id=rule.id if rule else None,
                filtered_by=filtered_by,
                duplicate=duplicate,
                twin_of=event.twin_of,
                evidence=evidence.kept(event.source, event.raw),
            )
        )
    _absorb(incident, event, verdict, filtered_by is not None, duplicate)
    incident.waves = episode.next_wave(incident.waves, previous, event.occurred_at)


def _absorb(
    incident: Incident,
    signal: Signal,
    verdict: str | None,
    filtered: bool = False,
    duplicate: bool = False,
) -> None:
    """What a signal changes in an incident's summary. Every signal is counted and moves the
    times, but one the owner called not suspicious or low priority, or whose noise filters set
    aside, changes nothing else, unless every signal so far was such a one: then the incident is
    described by them, as it has to be by something, until a signal that counts turns up and takes
    over.

    A duplicate (the same alert another program reported moments before) is counted on its own,
    not as a signal, and adds only what it brings that the first didn't: the program that agrees,
    a higher severity. One whose first was set aside, or that came before anything counted, adds
    nothing."""
    counting = (
        incident.signal_count - verdicts.muted(incident.verdict_counts) - incident.filtered_count
    )
    muted = filtered or verdict in verdicts.MUTING
    incident.first_seen_at = min(incident.first_seen_at, signal.occurred_at)
    incident.last_seen_at = max(incident.last_seen_at, signal.occurred_at)
    if duplicate:
        incident.duplicate_count += 1
        if not muted and counting:
            _inform(incident, signal)
        return
    incident.signal_count += 1
    if filtered:
        incident.filtered_count += 1
    if verdict is not None:
        incident.verdict_counts = {
            **incident.verdict_counts,
            verdict: incident.verdict_counts.get(verdict, 0) + 1,
        }
    if muted and counting:
        return
    if not muted and not counting and incident.signal_count > 1:
        _describe(incident, signal)
    _inform(incident, signal)
    # One signal that did more than knock is enough, whatever the others did.
    incident.knocking = bool(incident.knocking) and door.is_knocking(signal)


def _inform(incident: Incident, signal: Signal) -> None:
    """What a signal that counts adds to what the incident says of itself."""
    if signal.severity > incident.severity:
        incident.severity = signal.severity
        incident.top_source = signal.source
        incident.top_summary = signal.signature or signal.summary
    if signal.source not in incident.sources:
        incident.sources = sorted({*incident.sources, signal.source})
    incident.addresses = _with(incident.addresses, addresses_of(signal), incident.subject)
    incident.banned = incident.banned or signal.kind == "decision"
    activity = episode.activity_of(signal)
    if activity is not None and activity not in incident.activities:
        incident.activities = sorted({*incident.activities, activity})
    incident.ports = episode.with_ports(incident.ports, signal.dst_port)
    incident.stages = stages.with_stage(incident.stages, signal)


def _with(known: list[Address], new: list[Address], subject: str) -> list[Address]:
    """The addresses an incident names, with the new ones added, the subject first."""
    wanted = [address for address in new if address not in known]
    if not wanted or len(known) >= MAX_ADDRESSES:
        return known
    combined = [*known, *wanted]
    # The subject goes first and the rest keep their order. An address is named once, so there is
    # at most one to move, and looking stops when it is found.
    found = next((at for at, address in enumerate(combined) if str(address) == subject), 0)
    if found:
        combined.insert(0, combined.pop(found))
    return combined[:MAX_ADDRESSES]


def _title_of(incident: Incident, rule_title: str) -> str:
    """The title the rules give an incident, except that a catch-up says how many alerts it folded
    in, and from which interface."""
    if not incident.subject.startswith(CATCH_UP_PREFIX):
        return rule_title
    iface = incident.subject.removeprefix(CATCH_UP_PREFIX)
    return f"{incident.signal_count} ntopng alerts folded in from the first half hour on {iface}"


def _score(incident: Incident) -> None:
    others = [address for address in incident.addresses if str(address) != incident.subject]
    muted = verdicts.muted(incident.verdict_counts)
    filtered = incident.filtered_count
    incident.verdict = verdicts.rollup(incident.verdict_counts, incident.signal_count)
    facts = rules.Facts(
        subject=incident.subject,
        severity=Severity(incident.severity),
        top_source=incident.top_source,
        top_summary=incident.top_summary,
        sources=incident.sources,
        signal_count=incident.signal_count - muted - filtered,
        banned=incident.banned,
        others=len(others),
        muted=muted,
        filtered=filtered,
        threats=incident.verdict_counts.get(verdicts.THREAT, 0),
        block=incident.block
        if episode.neighbours_of(incident.subject, incident.block, incident.addresses)
        else None,
    )
    assessment = rules.assess(facts)
    incident.confidence = assessment.confidence
    incident.reasons = assessment.as_json()
    incident.title = _title_of(incident, rules.title_of(facts))
    key = families.key_of(incident)
    if incident.family_key != key:
        # Said differently now: it is another kind of thing, and its family follows.
        incident.family_key = key
        incident.family_id = None


def _shape(incident: Incident, signals: Sequence[IncidentSignal]) -> None:
    """Works out what an incident from before episodes were known has of them, from its signals
    as they were judged, and nothing else of it."""
    counting = [
        signal
        for signal in signals
        if signal.verdict not in verdicts.MUTING and signal.filtered_by is None
    ] or signals
    incident.block = episode.block_of_subject(incident.subject)
    # No signals at all can't happen, but a zero would have it looked at again for ever.
    incident.waves = episode.waves_of([signal.occurred_at for signal in signals]) if signals else 1
    incident.activities = sorted(
        {activity for signal in counting if (activity := episode.activity_of(signal))}
    )
    ports: list[int] = []
    for signal in counting:
        ports = episode.with_ports(ports, signal.dst_port)
    incident.ports = ports


def _signals_of(db: Session, incident: Incident) -> list[IncidentSignal]:
    return list(
        db.scalars(
            select(IncidentSignal)
            .where(IncidentSignal.incident_id == incident.id)
            .order_by(IncidentSignal.occurred_at, IncidentSignal.id)
        )
    )


def _signals_of_each(db: Session, ids: Sequence[int]) -> dict[int, list[IncidentSignal]]:
    """The signals of each of the incidents, oldest first, read in one query. What the program
    reported besides the facts (``evidence``) is the biggest part of a signal, and nothing that
    judges one reads it, so it is left unread."""
    found: dict[int, list[IncidentSignal]] = {}
    for signal in db.scalars(
        select(IncidentSignal)
        .where(IncidentSignal.incident_id.in_(ids))
        .options(defer(IncidentSignal.evidence))
        .order_by(IncidentSignal.incident_id, IncidentSignal.occurred_at, IncidentSignal.id)
    ):
        found.setdefault(signal.incident_id, []).append(signal)
    return found


def _backfill(db: Session) -> list[Incident]:
    """Gives the incidents from before episodes were known what they have of them, a batch at a
    time. Only the open ones are returned: they may be one episode with another."""
    old = db.scalars(
        select(Incident).where(Incident.waves == 0).order_by(Incident.id).limit(BATCH)
    ).all()
    for incident in old:
        _shape(incident, _signals_of(db, incident))
    return [incident for incident in old if incident.status != "resolved"]


def _backfill_knocking(db: Session) -> int:
    """Says of the incidents from before knocking was known whether they only knocked, a batch at
    a time, from their signals as they were judged. Gives back how many it said."""
    old = db.scalars(
        select(Incident)
        .where(Incident.knocking.is_(None))
        .order_by(Incident.id.desc())
        .limit(BATCH)
    ).all()
    signals = _signals_of_each(db, [incident.id for incident in old])
    for incident in old:
        counting = [
            signal
            for signal in signals.get(incident.id, [])
            if not signal.duplicate
            and signal.verdict not in verdicts.MUTING
            and signal.filtered_by is None
        ]
        # One with more signals than it lists, or none that count, is left where it was.
        complete = incident.signal_count <= MAX_SIGNALS
        incident.knocking = (
            complete and bool(counting) and all(door.is_knocking(signal) for signal in counting)
        )
    return len(old)


def fits(one: Incident, other: Incident, gaps: episode.Gaps) -> bool:
    """Whether two incidents are one episode: a scan or a brute force that both did, no further
    apart than the gap for it, and no longer together than an incident goes. A catch-up is about
    an interface, not an address, so it is never one."""
    if one.subject.startswith(CATCH_UP_PREFIX) or other.subject.startswith(CATCH_UP_PREFIX):
        return False
    shared = next(
        (item for item in episode.GROUPED if item in one.activities and item in other.activities),
        None,
    )
    if shared is None:
        return False
    apart = max(one.first_seen_at, other.first_seen_at) - min(one.last_seen_at, other.last_seen_at)
    span = max(one.last_seen_at, other.last_seen_at) - min(one.first_seen_at, other.first_seen_at)
    return apart <= gaps.of(shared) and span < episode.MAX_SPAN


def _merge(
    db: Session,
    keep: Incident,
    drop: Incident,
    verdict_rules: Sequence[VerdictRule],
    noise: Filters,
) -> None:
    """Folds one incident into the other: its signals (so their verdicts), its times and the last
    time its status was changed. Everything else is worked out again from the signals."""
    total = keep.signal_count + drop.signal_count
    for signal in _signals_of(db, drop):
        signal.incident_id = keep.id
    db.flush()
    keep.first_seen_at = min(keep.first_seen_at, drop.first_seen_at)
    keep.last_seen_at = max(keep.last_seen_at, drop.last_seen_at)
    keep.created_at = min(keep.created_at, drop.created_at)
    changed = [item for item in (keep.status_changed_at, drop.status_changed_at) if item]
    keep.status_changed_at = max(changed) if changed else None
    db.delete(drop)
    db.flush()
    _rebuild(db, keep, verdict_rules, noise)
    # What an incident that outgrew its timeline saw is counted, if not listed.
    if keep.signal_count < total:
        keep.signal_count = total
        _score(keep)


def _consolidate(
    db: Session,
    touched: dict[int, Incident],
    verdict_rules: Sequence[VerdictRule],
    noise: Filters,
) -> int:
    """Merges each incident that was touched with the ones of the same block and status that are
    one episode with it, the oldest keeping the rest. Incidents of another status are left as
    they are: someone changed that, and it is theirs to say. Returns how many were merged away."""
    merged = 0
    gaps = noise.gaps()
    for incident in sorted(touched.values(), key=lambda item: (item.first_seen_at, item.id)):
        current = incident
        while current.id in touched and current.block is not None:
            others = db.scalars(
                select(Incident).where(
                    Incident.block == current.block,
                    Incident.id != current.id,
                    Incident.status == current.status,
                )
            ).all()
            other = next((item for item in others if fits(current, item, gaps)), None)
            if other is None:
                break
            keep, drop = sorted((current, other), key=lambda item: (item.first_seen_at, item.id))
            _merge(db, keep, drop, verdict_rules, noise)
            touched.pop(drop.id, None)
            touched[keep.id] = keep
            current = keep
            merged += 1
    return merged


def correlate(db: Session, now: datetime) -> Result:
    """One run: reads the signals stored since the last, and files them. The caller commits, so
    that the incidents and the place the run got to are saved together or not at all."""
    if not db.scalar(select(func.pg_try_advisory_xact_lock(LOCK))):
        return Result(skipped=True)
    verdict_rules = verdicts.load(db)
    noise = filters.load(db)
    old = _backfill(db)
    told = _backfill_knocking(db)
    cursor = _cursor(db)
    events = db.scalars(
        select(Event)
        .where(
            Event.id > cursor,
            Event.occurred_at >= now - LOOKBACK,
            Event.received_at <= now - SETTLE,
            Event.kind.in_(KINDS),
            Event.severity >= MIN_SEVERITY,
        )
        .order_by(Event.id)
        .limit(BATCH)
    ).all()
    if not events and not old:
        # What was only told whether it knocked is said differently now, so pages reload.
        return Result(updated=told)
    touched: dict[int, Incident] = {}
    created = 0
    gaps = noise.gaps()
    starts = _catch_up_starts(db, events, cursor)
    # In the order they happened, so a signal that was stored late still lands in place.
    for event in sorted(events, key=lambda item: (item.occurred_at, item.id)):
        incident, started = _place(db, event, starts, gaps)
        if started:
            created += 1
        _join(db, incident, event, verdict_rules, noise)
        touched[incident.id] = incident
    filed = len(touched)
    for incident in touched.values():
        if noise.thin_low_signals > 1 and incident.signal_count <= MAX_SIGNALS:
            # Judged as a whole, as a thin incident is one its signals make so (see filters).
            _rebuild(db, incident, verdict_rules, noise)
        else:
            _score(incident)
    merged = _consolidate(db, {**{item.id: item for item in old}, **touched}, verdict_rules, noise)
    importance.refresh(db, [*touched, *(item.id for item in old)])
    if events:
        _move_cursor(db, events[-1].id)
    return Result(
        events=len(events),
        created=created,
        updated=filed - created,
        merged=merged,
        behind=len(events) == BATCH,
    )


def _judge(
    signals: Sequence[IncidentSignal], verdict_rules: Sequence[VerdictRule], noise: Filters
) -> bool:
    """Judges each signal by the rules and the filters as they are, and says whether any of them
    came out differently than it was."""
    before = [(signal.verdict_rule_id, signal.verdict, signal.filtered_by) for signal in signals]
    for signal in signals:
        rule, signal.filtered_by = _decide(signal, verdict_rules, noise)
        signal.verdict = rule.verdict if rule else None
        signal.verdict_rule_id = rule.id if rule else None
    # Whether an incident is thin is a matter of all its signals, so it is decided after each one
    # has its verdict or its filter, and the signals it sets aside are the ones nothing else did.
    if filters.too_thin(signals, noise.thin_low_signals):
        for signal in signals:
            signal.filtered_by = signal.filtered_by or filters.THIN
    return before != [
        (signal.verdict_rule_id, signal.verdict, signal.filtered_by) for signal in signals
    ]


def _rebuild(
    db: Session,
    incident: Incident,
    verdict_rules: Sequence[VerdictRule],
    noise: Filters,
    signals: Sequence[IncidentSignal] | None = None,
    *,
    only_if_judged_differently: bool = False,
) -> None:
    """Works an incident's summary out again from its signals, judged by the rules and the
    filters as they are. The signals are read here unless the caller has them already, oldest
    first (see ``_signals_of_each``).

    An incident whose signals all come out as they were, which is most of those a verdict is
    looked for in (see ``reach``), is left as it is when asked to (``only_if_judged_differently``):
    its summary is already what its signals say."""
    if signals is None:
        signals = db.scalars(
            select(IncidentSignal)
            .where(IncidentSignal.incident_id == incident.id)
            .order_by(IncidentSignal.occurred_at, IncidentSignal.id)
        ).all()
    if not _judge(signals, verdict_rules, noise) and only_if_judged_differently:
        return
    first, last = incident.first_seen_at, incident.last_seen_at
    # What an incident saw beyond its timeline can't be asked again, so it keeps its word.
    unlisted_knocked = (
        incident.knocking is not False
        or incident.signal_count + incident.duplicate_count <= len(signals)
    )
    _describe(incident, signals[0])
    incident.signal_count = 0
    incident.verdict_counts = {}
    incident.filtered_count = 0
    incident.duplicate_count = 0
    for signal in signals:
        _absorb(incident, signal, signal.verdict, signal.filtered_by is not None, signal.duplicate)
    # What an incident that outgrew its timeline saw after it is not there to be read again, but
    # it was seen, and the incident still ends when it did.
    incident.first_seen_at = min(first, incident.first_seen_at)
    incident.last_seen_at = max(last, incident.last_seen_at)
    incident.waves = episode.waves_of([signal.occurred_at for signal in signals])
    incident.knocking = bool(incident.knocking) and unlisted_knocked
    _score(incident)


def hold(db: Session) -> None:
    """Waits for a run that is under way, and keeps the next from starting, until the caller
    commits. What a verdict or a filter is, and what the incidents say because of it, then change
    together."""
    db.execute(select(func.pg_advisory_xact_lock(LOCK)))


def reach(db: Session, rule: VerdictRule) -> set[int]:
    """The ids of the incidents that are not over and that a verdict rule can make a difference to:
    the ones with a signal it was applied to, or could be applied to now. A signal is judged by the
    rules it matches and by nothing else, so a rule that is given, changed or taken back leaves the
    other incidents as they are. Asked before a rule is taken back, while its signals say so.

    This is a superset: a rule that names a destination is looked for by its address only, and an
    incident that turns out not to change is judged again to the same result."""
    named: list[ColumnElement[bool]] = []
    if rule.source is not None:
        named.append(IncidentSignal.source == rule.source)
    if rule.signature is not None:
        named.append(IncidentSignal.signature == rule.signature)
    if rule.address is not None:
        named.append(
            or_(
                IncidentSignal.src_address == rule.address,
                IncidentSignal.dst_address == rule.address,
            )
        )
    # A rule always names something (see ``VerdictIn``), so this is never every signal.
    touched = or_(IncidentSignal.verdict_rule_id == rule.id, and_(*named))
    return set(
        db.scalars(
            select(IncidentSignal.incident_id)
            .join(Incident, Incident.id == IncidentSignal.incident_id)
            .where(Incident.status != "resolved", touched)
            .distinct()
        )
    )


def reapply(db: Session, only: Collection[int] | None = None) -> None:
    """Judges the signals of the incidents that are not over again, after the owner gave, changed
    or took back a verdict, or changed the noise filters. One that is over is history and keeps
    what was said at the time. The caller commits, with the verdict or the filters.

    With ``only``, just those incidents (see ``reach``): one verdict is not worth judging every
    signal there is again, which is what a filter, which can change any of them, needs.

    An incident with more signals than it lists (``MAX_SIGNALS``) is judged by the ones it lists,
    and counts those."""
    hold(db)
    if only is not None and not only:
        return
    verdict_rules = verdicts.load(db)
    noise = filters.load(db)
    query = select(Incident).where(Incident.status != "resolved").order_by(Incident.id)
    if only is not None:
        query = query.where(Incident.id.in_(only))
    found = db.scalars(query).all()
    for start in range(0, len(found), REAPPLY_CHUNK):
        chunk = found[start : start + REAPPLY_CHUNK]
        signals = _signals_of_each(db, [incident.id for incident in chunk])
        # Nothing is read in between, so what is changed is written once for the chunk.
        with db.no_autoflush:
            for incident in chunk:
                _rebuild(
                    db,
                    incident,
                    verdict_rules,
                    noise,
                    signals.get(incident.id, []),
                    only_if_judged_differently=True,
                )
        db.flush()
