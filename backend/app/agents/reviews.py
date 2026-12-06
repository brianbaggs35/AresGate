"""The owner's decision about a finding that Mission control lists: that they verified it, or that
it is safe, and, for a safe one, that what it names is safe too.

A decision is kept for the finding as the agent words it (``graph.same`` of its title), so the
agent's next run, which reports the same finding again, doesn't bring it back. Marking a finding
safe may also give a "not suspicious" verdict to the incidents it cites, which is the same verdict
the owner gives on the Incidents page: one for each address, and judged again at once."""

from datetime import datetime
from typing import Final

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.agents import attention
from app.agents.graph import same
from app.incidents import bulk
from app.models import AgentFindingReview, AgentRun, Incident

VERIFIED: Final = "verified"
SAFE: Final = "safe"
NOTE: Final = "Marked safe from Mission control: "
MAX_NOTE: Final = 500


def reported(db: Session, agent_id: int, title: str) -> dict[str, object] | None:
    """The finding of the agent's last finished run that has this title, as the agent worded it,
    or None if the run no longer reports it."""
    runs = {agent.id: run for agent, run in attention.latest(db)}
    run = runs.get(agent_id)
    return None if run is None else _titled(run, same(title))


def _titled(run: AgentRun, wanted: str) -> dict[str, object] | None:
    return next(
        (item for item in run.findings if same(str(item.get("title", ""))) == wanted),
        None,
    )


def record(db: Session, agent_id: int, title: str, decision: str, now: datetime) -> None:
    """Keeps the decision, replacing an earlier one about the same finding."""
    statement = insert(AgentFindingReview).values(
        agent_id=agent_id, finding=same(title), decision=decision, title=title, reviewed_at=now
    )
    db.execute(
        statement.on_conflict_do_update(
            constraint="uq_agent_finding_reviews_agent_id_finding",
            set_={
                "decision": statement.excluded.decision,
                "title": statement.excluded.title,
                "reviewed_at": statement.excluded.reviewed_at,
            },
        )
    )


def incidents_of(db: Session, found: dict[str, object]) -> list[Incident]:
    """The incidents a finding cites that still exist."""
    ids = {
        int(cite["key"])
        for cite in attention.cites_of(found)
        if cite["kind"] == "incident" and cite["key"].isdecimal()
    }
    if not ids:
        return []
    return list(db.scalars(select(Incident).where(Incident.id.in_(ids)).order_by(Incident.id)))


def mark_safe(db: Session, incidents: list[Incident], title: str) -> bulk.Done:
    """Says that what the incidents are about is not suspicious. The caller judges the signals
    again and commits."""
    return bulk.give_verdict(db, incidents, "not_suspicious", (NOTE + title)[:MAX_NOTE], apply=True)
