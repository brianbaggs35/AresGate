"""One pass of Autopilot, and taking back what a pass did.

A pass does four things, in this order:

1. **Reviews.** Every decision of the AI that waits for the owner counts, as with the review
   setting on *automatically*. It stays on the Review page, where it can still be disagreed with.
2. **Classifying.** What the AI is sure is a false positive is given the AI's own verdict, as with
   clearing set to *automatically*, within the owner's limits on what may be cleared. Each can be
   taken back, and the AI does not give it again.
3. **Cleaning up.** Incidents that are not serious, have been quiet for a day and that nobody has
   touched are resolved: repeats of one that stays, ones untouched for days, and ones that only
   knocked at the door. They are resolved and never dismissed, so that anything new from the same
   address starts a new incident and is judged afresh.
4. **Findings.** A finding of an agent that cites only incidents nobody needs to look at is marked
   verified, so that Mission control stops listing it.

It never blocks anything, never changes the network or a program that reports to AresGate, and never
touches a critical incident or one the owner has said something about."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, cast

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app import audit
from app.agents import attention as findings
from app.agents import proposals, reviews
from app.agents.graph import same
from app.ai import clearing, clearing_settings, review_queue
from app.audit import Action, Outcome
from app.autopilot import settings
from app.incidents import attention, bulk, cleanup, filters
from app.models import AgentFindingReview, AiTriage, AutopilotAction, Incident, IncidentFamily
from app.review import service as review
from app.threats import calls
from app.threats import settings as threat_settings

# The most false positives cleared in one pass, so that a pass stays short.
CLEARS_A_PASS: Final = 20
# How long an incident has had no new signal before it is closed. No signal joins an incident
# after a day of quiet, so closing it then splits nothing that was still going on.
QUIET_FOR: Final = timedelta(days=1)
KNOCKED: Final = "knocked"
FINDING: Final = "finding"
RESOLVED: Final = "resolved"
# The findings Autopilot may settle. A critical one is always the owner's.
SETTLEABLE: Final = ("high", "medium")
MAX_KEY: Final = 320
MAX_TITLE: Final = 200
# How long what it did is listed.
KEPT_FOR: Final = timedelta(days=90)


class Undone(Exception):
    """It was taken back already."""


@dataclass(frozen=True)
class Result:
    """What one pass did: decisions accepted, false positives cleared, incidents closed and
    findings settled."""

    reviewed: int = 0
    cleared: int = 0
    closed: int = 0
    findings: int = 0

    @property
    def changed(self) -> bool:
        return any((self.reviewed, self.cleared, self.closed, self.findings))


def pass_once(db: Session, now: datetime) -> Result:
    """Does what there is to do, if Autopilot is on. The caller commits."""
    db.execute(delete(AutopilotAction).where(AutopilotAction.created_at < now - KEPT_FOR))
    if not settings.enabled(db):
        return Result()
    return Result(
        reviewed=_accept_reviews(db),
        cleared=_clear(db, now),
        closed=_tidy(db, now),
        findings=_settle_findings(db, now),
    )


def _accept_reviews(db: Session) -> int:
    incidents = db.scalars(
        update(AiTriage)
        .where(AiTriage.review == review.PENDING)
        .values(review=review.AUTO)
        .returning(AiTriage.incident_id)
    ).all()
    families = db.scalars(
        update(IncidentFamily)
        .where(IncidentFamily.review == review.PENDING)
        .values(review=review.AUTO)
        .returning(IncidentFamily.id)
    ).all()
    if incidents:
        calls.sync(db, incidents)
    for family in families:
        calls.sync(db, family_id=family)
    return len(incidents) + len(families)


def _clear(db: Session, now: datetime) -> int:
    """Gives the verdicts the AI suggested before it was allowed to give them itself, or that the
    day's cap held back."""
    policy = clearing_settings.in_effect(db)
    tuning = threat_settings.load(db)
    cleared = 0
    for item in review_queue.waiting(db, policy, tuning):
        if cleared >= CLEARS_A_PASS:
            break
        if clearing.clear(db, item.incident, item.reading, tuning, now, policy) is not None:
            cleared += 1
    return cleared


def _closable(db: Session, ids: Sequence[int], now: datetime) -> list[Incident]:
    """Those of the incidents that are still open, have been quiet long enough and that nobody,
    Autopilot included, has set the status of or given a verdict on."""
    return list(
        db.scalars(
            select(Incident)
            .where(
                Incident.id.in_(ids),
                Incident.status == "open",
                Incident.status_changed_at.is_(None),
                Incident.verdict.is_(None),
                Incident.last_seen_at < now - QUIET_FOR,
            )
            .order_by(Incident.id)
        )
    )


def _knocked(db: Session, now: datetime) -> list[int]:
    """The incidents that only knocked at the door and have gone quiet."""
    return list(
        db.scalars(
            select(Incident.id)
            .where(
                Incident.status == "open",
                Incident.status_changed_at.is_(None),
                Incident.verdict.is_(None),
                Incident.last_seen_at < now - QUIET_FOR,
                attention.at_door_clause(threat_settings.load(db)),
            )
            .order_by(Incident.id)
            .limit(cleanup.MAX_INCIDENTS)
        )
    )


def _many(count: int, one: str, more: str) -> str:
    return f"1 {one}" if count == 1 else f"{count} {more}"


def _close(
    db: Session,
    incidents: Sequence[Incident],
    kind: str,
    key: str,
    title: str,
    detail: str,
    now: datetime,
) -> int:
    done = bulk.set_status(incidents, RESOLVED, now=now, apply=True)
    _record(db, kind, key, title, detail, done.ids, {"statuses": done.statuses}, now)
    return done.changed


def _record(
    db: Session,
    kind: str,
    key: str,
    title: str,
    detail: str,
    incidents: Sequence[int],
    undo: dict[str, object],
    now: datetime,
) -> None:
    db.add(
        AutopilotAction(
            kind=kind,
            key=key[:MAX_KEY],
            title=title[:MAX_TITLE],
            detail=detail,
            incident_ids=list(incidents),
            undo=undo,
            created_at=now,
        )
    )
    audit.record(
        db,
        Action.AUTOPILOT_TIDIED,
        Outcome.SUCCESS,
        detail={"kind": kind, "incidents": len(incidents)},
        now=now,
    )


def _tidy(db: Session, now: datetime) -> int:
    closed = 0
    for item in [*cleanup.duplicates(db), *cleanup.stale(db, now)]:
        incidents = _closable(db, item.incidents, now)
        if item.confidence < proposals.AUTO_FROM or not incidents:
            continue
        number = _many(len(incidents), "incident", "incidents")
        if item.kind == cleanup.DUPLICATES:
            keep = db.get_one(Incident, item.keep)
            title = f"Closed {number} saying the same as one that stays"
            detail = f"“{keep.title}” was open more than once. Incident {keep.id} stays open."
        else:
            title = f"Closed {number} nothing had touched for days"
            detail = f"No new signal for {cleanup.STALE_AFTER.days} days, and none was serious."
        closed += _close(db, incidents, item.kind, item.key, title, detail, now)
    knocked = _closable(db, _knocked(db, now), now)
    if knocked:
        closed += _close(
            db,
            knocked,
            KNOCKED,
            KNOCKED,
            f"Closed {_many(len(knocked), 'incident', 'incidents')} that only knocked",
            "Scans, probes, what was blocked and bans from the internet, quiet for a day.",
            now,
        )
    return closed


def _quiet_cites(
    db: Session, found: dict[str, object], floor: int, tuning: threat_settings.Tuning
) -> list[Incident]:
    """The incidents a finding cites, where it cites nothing but incidents and nobody needs to look
    at any of them; otherwise none."""
    cites = findings.cites_of(found)
    if not cites or any(cite["kind"] != "incident" for cite in cites):
        return []
    incidents = reviews.incidents_of(db, found)
    # One that is gone can't be checked, so the finding is left to the owner.
    if len(incidents) != len({cite["key"] for cite in cites}):
        return []
    if any(attention.needs_you(incident, floor, tuning) for incident in incidents):
        return []
    return incidents


def _settle_findings(db: Session, now: datetime) -> int:
    tuning = threat_settings.load(db)
    floor = filters.load(db).confidence_floor
    decided = findings.reviewed(db)
    taken_back = set(
        db.scalars(
            select(AutopilotAction.key).where(
                AutopilotAction.kind == FINDING, AutopilotAction.undone_at.is_not(None)
            )
        )
    )
    settled = 0
    for agent, run in findings.latest(db):
        for found in run.findings:
            title = str(found.get("title", ""))
            wanted = same(title)
            key = f"{FINDING}:{agent.id}:{wanted}"[:MAX_KEY]
            settled_before = (agent.id, wanted) in decided or key in taken_back
            if found.get("severity") not in SETTLEABLE or settled_before:
                continue
            incidents = _quiet_cites(db, found, floor, tuning)
            if not incidents:
                continue
            reviews.record(db, agent.id, title, reviews.VERIFIED, now)
            decided.add((agent.id, wanted))
            _record(
                db,
                FINDING,
                key,
                f"Cleared a finding of {agent.name}",
                f"“{title}” cites only incidents that nobody needs to look at.",
                [incident.id for incident in incidents],
                {"finding": [agent.id, wanted]},
                now,
            )
            settled += 1
    return settled


def undo(db: Session, action: AutopilotAction, now: datetime) -> None:
    """Takes back what was done: the incidents get the status they had, or the finding is listed
    again. Autopilot does not do the same thing again. The caller commits."""
    if action.undone_at is not None:
        raise Undone("This has already been taken back.")
    if action.kind == FINDING:
        agent_id, wanted = cast("list[object]", action.undo["finding"])
        db.execute(
            delete(AgentFindingReview).where(
                AgentFindingReview.agent_id == agent_id, AgentFindingReview.finding == wanted
            )
        )
    else:
        bulk.take_back(db, cast("dict[str, list[int]]", action.undo["statuses"]), [], now=now)
    action.undone_at = now
