"""Autopilot: the switch, what it needs to be of use, and what it has tidied. For someone signed
in."""

from typing import Annotated, Literal, cast

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import AwareDatetime, BaseModel, ConfigDict
from sqlalchemy import select

from app.ai import service
from app.ai.triage import POLICIES
from app.api.deps import Db, SignedIn, record_audit, signed_in
from app.audit import Action, Outcome
from app.autopilot import pilot, settings
from app.models import AutopilotAction, AutopilotSettings, utcnow

router = APIRouter(prefix="/autopilot", tags=["autopilot"], dependencies=[Depends(signed_in)])

# The most of what it did that is listed.
SHOWN = 50

Kind = Literal["duplicates", "stale", "knocked", "finding"]


class ActionOut(BaseModel):
    """One thing Autopilot tidied, and whether it was taken back."""

    id: int
    kind: Kind
    title: str
    detail: str
    incidents: list[int]
    created_at: AwareDatetime
    undone_at: AwareDatetime | None


class AutopilotOut(BaseModel):
    enabled: bool
    # Whether AI is on and set up, without which only the cleaning up happens.
    ai: bool
    # Whether the usage level has the AI read incidents without being asked.
    reads: bool
    updated_at: AwareDatetime | None
    actions: list[ActionOut]


class AutopilotIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


def _action(row: AutopilotAction) -> ActionOut:
    return ActionOut(
        id=row.id,
        kind=cast(Kind, row.kind),
        title=row.title,
        detail=row.detail,
        incidents=list(row.incident_ids),
        created_at=row.created_at,
        undone_at=row.undone_at,
    )


def _shown(db: Db) -> AutopilotOut:
    chosen = service.usage(db, utcnow())
    on = chosen.enabled and chosen.provider is not None
    level = POLICIES[chosen.usage_level]
    row = db.get(AutopilotSettings, 1)
    actions = db.scalars(
        select(AutopilotAction)
        .order_by(AutopilotAction.created_at.desc(), AutopilotAction.id.desc())
        .limit(SHOWN)
    )
    return AutopilotOut(
        enabled=settings.enabled(db),
        ai=on,
        reads=on and level.minimum is not None,
        updated_at=row.updated_at if row else None,
        actions=[_action(action) for action in actions],
    )


@router.get("")
def get_autopilot(db: Db) -> AutopilotOut:
    """Whether Autopilot is on, and what it has done."""
    found = _shown(db)
    db.commit()
    return found


@router.put("")
def change_autopilot(
    body: AutopilotIn,
    auth: Annotated[SignedIn, Depends(signed_in)],
    request: Request,
    db: Db,
) -> AutopilotOut:
    """Turns Autopilot on or off. Turning it off stops it; what it did stays, and can still be
    taken back."""
    if settings.save(db, body.enabled, utcnow()):
        record_audit(
            db,
            request,
            Action.AUTOPILOT_CHANGED,
            Outcome.SUCCESS,
            user=auth.user,
            detail={"enabled": body.enabled},
        )
    found = _shown(db)
    db.commit()
    return found


@router.post(
    "/actions/{action_id}/undo",
    responses={
        404: {"description": "There is no such action."},
        409: {"description": "It was taken back already."},
    },
)
def undo_action(
    action_id: int,
    auth: Annotated[SignedIn, Depends(signed_in)],
    request: Request,
    db: Db,
) -> ActionOut:
    """Takes back one thing Autopilot did, which it then doesn't do again."""
    found = db.get(AutopilotAction, action_id)
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such action.")
    try:
        pilot.undo(db, found, utcnow())
    except pilot.Undone as error:
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from error
    record_audit(
        db,
        request,
        Action.AUTOPILOT_UNDONE,
        Outcome.SUCCESS,
        user=auth.user,
        detail={"kind": found.kind, "incidents": len(found.incident_ids)},
    )
    db.commit()
    return _action(found)
