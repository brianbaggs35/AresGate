"""The internet addresses AresGate has learned only ever scan, what that is based on, and the
owner's word on each (see ``app/probes/learning.py``)."""

from ipaddress import ip_address
from typing import Annotated, Final, Literal, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import AwareDatetime, BaseModel
from sqlalchemy import ColumnElement, func, or_, select

from app.api.deps import Db, SignedIn, record_audit, signed_in
from app.audit import Action, Outcome
from app.models import Incident, ProbeSource, utcnow
from app.probes import learning

router = APIRouter(prefix="/probes", tags=["probes"], dependencies=[Depends(signed_in)])

MAX_PAGE: Final = 100
PAGE: Final = 25
NOTHING_LEARNED: Final = "AresGate has learned nothing of that address."
STATUSES: Final = ("watching", "scanner", "turned", "loud")

type ProbeStatus = Literal["watching", "scanner", "turned", "loud"]
type ProbeCall = Literal["scanner", "loud"]


class ProbeOut(BaseModel):
    """What AresGate has learned of one address that scanned."""

    address: str
    # ``watching``: seen scanning, not yet enough to say. ``scanner``: a scanner, whose scanning is
    # set aside. ``turned``: it scanned and then went on to more, so its alerts stay loud.
    # ``loud``: the owner said to keep its alerts loud.
    status: ProbeStatus
    # Why, in words.
    reason: str
    block: str | None
    first_seen_at: AwareDatetime
    last_seen_at: AwareDatetime
    # How many of its incidents were only scanning, on how many different days, across how many
    # different destination ports.
    scans: int
    days: int
    ports: int
    # How many of its incidents were something else, and how many of those went beyond scanning.
    others: int
    escalations: int
    escalated_at: AwareDatetime | None
    # GreyNoise has seen it scan the whole internet, and an AI that read one of its incidents
    # called it a probe or noise.
    internet_scanner: bool
    ai_probe: bool
    owner_call: ProbeCall | None
    status_changed_at: AwareDatetime


class ProbeCounts(BaseModel):
    watching: int
    scanner: int
    turned: int
    loud: int


class ProbesOut(BaseModel):
    # How many match, of which ``items`` is one page, and how many addresses are in each status
    # whatever was asked for.
    total: int
    counts: ProbeCounts
    # How many incidents that are going on are set aside for being only a known scanner's scanning.
    set_aside: int
    items: list[ProbeOut]


class CallIn(BaseModel):
    # ``scanner``: it is one, whatever has been learned (what it does beyond scanning still
    # shows). ``loud``: never treat it as one. None takes the word back.
    call: ProbeCall | None


def probe_out(row: ProbeSource) -> ProbeOut:
    return ProbeOut(
        address=row.address,
        status=cast(ProbeStatus, row.status),
        reason=row.reason,
        block=row.block,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        scans=row.scans,
        days=row.days,
        ports=row.ports,
        others=row.others,
        escalations=row.escalations,
        escalated_at=row.escalated_at,
        internet_scanner=row.internet_scanner,
        ai_probe=row.ai_quiet > 0,
        owner_call=cast(ProbeCall | None, row.owner_call),
        status_changed_at=row.status_changed_at,
    )


def _shown() -> ColumnElement[bool]:
    """Which rows the page lists: the ones that scanned, and the ones the owner said something
    of."""
    return or_(ProbeSource.scans > 0, ProbeSource.owner_call.is_not(None))


@router.get("")
def list_probes(
    db: Db,
    state: Annotated[ProbeStatus | None, Query(alias="status")] = None,
    q: Annotated[str | None, Query(max_length=45)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = PAGE,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> ProbesOut:
    """The addresses AresGate has learned of, the ones seen most recently first."""
    shown = _shown()
    counts = dict(
        db.execute(
            select(ProbeSource.status, func.count()).where(shown).group_by(ProbeSource.status)
        ).all()
    )
    query = select(ProbeSource).where(shown)
    if state is not None:
        query = query.where(ProbeSource.status == state)
    if q:
        wanted = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(ProbeSource.address.like(f"{wanted}%", escape="\\"))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(
        query.order_by(ProbeSource.last_seen_at.desc(), ProbeSource.address)
        .limit(limit)
        .offset(offset)
    )
    set_aside = (
        db.scalar(
            select(func.count()).where(Incident.scanner, Incident.status.in_(learning.ACTIVE))
        )
        or 0
    )
    return ProbesOut(
        total=total,
        counts=ProbeCounts(**{name: counts.get(name, 0) for name in STATUSES}),
        set_aside=set_aside,
        items=[probe_out(row) for row in rows],
    )


@router.put("/{address}/call")
def call_probe(
    address: str,
    body: CallIn,
    auth: Annotated[SignedIn, Depends(signed_in)],
    request: Request,
    db: Db,
) -> ProbeOut:
    """Says what the owner makes of an address: a scanner, or never to be treated as one. Their
    word comes before what AresGate has learned, and the incidents of the address follow at once.
    Taking the word back leaves it to what was learned."""
    try:
        found = ip_address(address)
    except ValueError:
        found = None
    if found is None or not found.is_global:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "That isn't an address on the internet."
        )
    subject = str(found)
    before = db.get(ProbeSource, subject)
    was = before.owner_call if before else None
    row = learning.set_call(db, subject, body.call, utcnow())
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, NOTHING_LEARNED)
    record_audit(
        db,
        request,
        Action.PROBES_CALLED,
        Outcome.SUCCESS,
        user=auth.user,
        detail={
            "address": subject,
            "call": body.call or "none",
            "from_call": was or "none",
        },
    )
    learning.refresh(db, [subject])
    db.commit()
    return probe_out(row)
