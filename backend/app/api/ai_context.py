"""What the owner tells the AI about their network, and what a provider would read of it. For
someone signed in."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from app.ai import catalog, gateway, network_context, service
from app.ai.redaction import Level, Redactor
from app.api.deps import Db, SignedIn, record_audit, signed_in
from app.audit import Action, Outcome
from app.models import utcnow

router = APIRouter(prefix="/ai/network-context", tags=["ai"], dependencies=[Depends(signed_in)])

# Room for what tidying takes out again, such as the carriage returns of a pasted Windows file.
MAX_SENT = network_context.MAX_LENGTH * 2


class ContextOut(BaseModel):
    text: str
    max_length: int
    updated_at: AwareDatetime | None


class ContextIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(max_length=MAX_SENT)


class PreviewOut(BaseModel):
    """The notes as the provider would be given them now."""

    text: str
    level: Level
    # Who would be asked, if a provider is chosen.
    provider: str | None


def _fits(text: str) -> str:
    kept = network_context.tidy(text)
    if len(kept) > network_context.MAX_LENGTH:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            [
                {
                    "type": "value_error",
                    "loc": ["body", "text"],
                    "msg": f"At most {network_context.MAX_LENGTH} characters.",
                }
            ],
        )
    return kept


def _shown(db: Db) -> ContextOut:
    row = service.usage(db, utcnow())
    return ContextOut(
        text=row.network_context,
        max_length=network_context.MAX_LENGTH,
        updated_at=row.network_context_updated_at,
    )


@router.get("")
def get_network_context(db: Db) -> ContextOut:
    """What the owner has written."""
    out = _shown(db)
    db.commit()
    return out


@router.put("")
def change_network_context(
    body: ContextIn,
    auth: Annotated[SignedIn, Depends(signed_in)],
    request: Request,
    db: Db,
) -> ContextOut:
    """Keeps what the owner wrote, which every question from now on is given. Empty clears it."""
    if network_context.save(db, _fits(body.text), utcnow()):
        record_audit(
            db,
            request,
            Action.AI_CONTEXT_CHANGED,
            Outcome.SUCCESS,
            user=auth.user,
        )
    out = _shown(db)
    db.commit()
    return out


@router.post("/preview")
def preview_network_context(body: ContextIn, db: Db) -> PreviewOut:
    """What the chosen provider would read of these notes. Nothing is sent to it."""
    now = utcnow()
    written = _fits(body.text)
    chosen = service.usage(db, now)
    definition = catalog.provider(chosen.provider) if chosen.provider else None
    if definition is not None:
        level = gateway.effective_level(definition, chosen.redaction)
    else:
        level = Level.BALANCED if chosen.redaction == Level.LOCAL else Level(chosen.redaction)
    redactor = Redactor(db, level, now)
    network_context.learn(db, redactor, written)
    shown = network_context.shown(redactor, written) if written else ""
    # Any stand-in made for it is kept, so that the preview and the real question agree.
    db.commit()
    return PreviewOut(text=shown, level=level, provider=definition.label if definition else None)
