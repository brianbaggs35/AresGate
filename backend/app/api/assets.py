"""Assets: the devices on the network, as every integration that can list them tells it, merged
into one list. Read-only, for someone signed in."""

from collections.abc import Sequence
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Literal, cast

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from pydantic import AwareDatetime, BaseModel, Field

from app.api.dashboard import SEVERITY_NAMES, SeverityName
from app.api.deps import Db, KeptInventory, SignedIn, record_audit, signed_in
from app.assets import detail, inventory, search
from app.assets import profile as profiles
from app.assets.detail import Reading
from app.assets.inventory import Asset, Listing
from app.assets.search import Sort
from app.audit import Action, Outcome
from app.devices import ways
from app.events.event import Severity
from app.models import utcnow
from app.threats import importance as weighing

router = APIRouter(prefix="/assets", tags=["assets"], dependencies=[Depends(signed_in)])

MAX_PAGE = 100
StatusName = Literal["online", "recent", "away"]
Judgement = Literal["malicious", "suspicious", "clean", "unknown"]
Importance = Literal["normal", "important", "critical"]
# The longest words a search takes in: more than any address or name.
MAX_SEARCH = 200
MAX_SOURCES = 8
KIND_PATTERN = "^(" + "|".join([search.UNCLASSIFIED, *(kind.key for kind in profiles.KINDS)]) + ")$"


class ListingOut(BaseModel):
    """One integration listing an asset, and how."""

    source: str
    source_name: str
    via: str
    via_label: str
    first_seen_at: AwareDatetime
    last_seen_at: AwareDatetime
    # Whether being listed this way says it is on the network now.
    presence: bool
    # For a machine with no hardware address that was merged into a device: by what.
    matched_by: Literal["address", "hostname"] | None
    # For a machine, the integration's word for how it is doing, such as active.
    state: str | None


class ProfileOut(BaseModel):
    """What the owner said an asset is."""

    kind: str
    kind_label: str
    # Whether it is a piece of the network itself, which carries other things' traffic.
    carries: bool
    purpose: str | None
    updated_at: AwareDatetime
    # How much it matters to the owner, which ranks the threats that touch it.
    importance: Importance


class KindOut(BaseModel):
    """One kind of asset the owner can pick."""

    key: str
    label: str
    group: str
    carries: bool
    # How much an asset of this kind usually matters, offered when the owner picks it.
    importance: Importance
    # Whether a threat that touched only assets of this kind takes more proof (guests, IoT).
    lowers: bool


class KindGroupOut(BaseModel):
    key: str
    label: str
    kinds: list[KindOut]


class KindCount(BaseModel):
    key: str
    label: str
    count: int


class IdentityOut(BaseModel):
    """What a device-fingerprinting service says a device is."""

    # The integration that said so (fingerbank), and its name.
    source: str
    source_name: str
    # ``identified``, or ``unknown`` when the service had no match.
    state: Literal["identified", "unknown"]
    # Why it was asked about: it is one of the owner's assets, or it is in an incident or threat.
    reason: Literal["asset", "incident"]
    # The most specific thing it is, and the whole path to it ("Phone, Tablet, or Wearable/...").
    name: str | None
    path: str | None
    manufacturer: str | None
    operating_system: str | None
    # How sure the service is, from 0 to 100.
    score: int | None
    checked_at: AwareDatetime


class RandomizedOut(BaseModel):
    """A made-up hardware address a device has used, for a device that uses a new one now and then
    and was listed under each."""

    mac: str
    first_seen_at: AwareDatetime
    last_seen_at: AwareDatetime
    # The addresses it had with it, the latest first.
    addresses: list[str]


class AssetOut(BaseModel):
    # What a page links to: device-12 or host-3.
    key: str
    kind: Literal["device", "host"]
    name: str
    hostname: str | None
    vendor: str | None
    mac: str | None
    # The hardware address was made up by the device (as a phone does on Wi-Fi), not the maker's.
    private_mac: bool
    # The addresses it has now, then the ones it had.
    addresses: list[str]
    current_addresses: int
    status: StatusName
    first_seen_at: AwareDatetime
    last_seen_at: AwareDatetime
    is_new: bool
    # Something says what it is: a name or a maker.
    identified: bool
    listings: list[ListingOut]
    # The ids of the interfaces whose networks hold one of its current addresses.
    interfaces: list[int]
    # One of the firewall's own addresses, which all the traffic to and from the Internet crosses.
    own: bool
    # What the owner said it is, if they did, and what its name and maker suggest it is.
    profile: ProfileOut | None
    suggested_kind: str | None
    suggested_label: str | None
    # What the fingerprinting service says it is, once it has been asked.
    identity: IdentityOut | None
    # Every made-up hardware address the device has used, the newest first, when it has used more
    # than one: they are one asset because they have the same host name.
    randomized: list[RandomizedOut]


class SupplierOut(BaseModel):
    """An integration that can list devices."""

    key: str
    name: str
    # Every connection it needs is set up.
    connected: bool
    # What it lists, such as the ARP table.
    ways: list[str]
    # How many assets it lists, in the whole inventory.
    assets: int


class InterfaceChoice(BaseModel):
    id: int
    name: str
    assets: int


class CountsOut(BaseModel):
    """How many are in each state, with every choice made but the state."""

    all: int
    online: int
    recent: int
    away: int


class AssetsOut(BaseModel):
    total: int
    items: list[AssetOut]
    counts: CountsOut
    suppliers: list[SupplierOut]
    # The interfaces that have networks to tell which assets are on them.
    interfaces: list[InterfaceChoice]
    # How many of the whole inventory each filter would find.
    new: int
    unidentified: int
    # When the first asset was first listed; null while there is none.
    watching_since: AwareDatetime | None
    # How many are on the Internet side (the provider's equipment, say) and so not in the list.
    outside: int
    # How many of the whole inventory the owner has classified as each kind, and how many they
    # have not classified.
    kinds: list[KindCount]
    unclassified: int


def _listing(item: Listing) -> ListingOut:
    way = ways.WAYS.get(item.via)
    return ListingOut(
        source=item.source,
        source_name=inventory.name_of(item.source),
        via=item.via,
        via_label=way.label if way else item.via,
        first_seen_at=item.first_seen_at,
        last_seen_at=item.last_seen_at,
        presence=item.presence,
        matched_by=item.matched_by,
        state=item.state,
    )


def asset_out(asset: Asset) -> AssetOut:
    return AssetOut(
        key=asset.key,
        kind=asset.kind,
        name=asset.name,
        hostname=asset.hostname,
        vendor=asset.vendor,
        mac=asset.mac,
        private_mac=asset.private_mac,
        addresses=[str(address) for address in asset.addresses],
        current_addresses=asset.current,
        status=asset.status,
        first_seen_at=asset.first_seen_at,
        last_seen_at=asset.last_seen_at,
        is_new=asset.is_new,
        identified=asset.identified,
        listings=[_listing(item) for item in asset.listings],
        interfaces=list(asset.interfaces),
        own=asset.own,
        profile=profile_out(asset.profile),
        suggested_kind=asset.suggested,
        suggested_label=profiles.BY_KEY[asset.suggested].label if asset.suggested else None,
        identity=identity_out(asset.identity),
        randomized=[
            RandomizedOut(
                mac=item.mac,
                first_seen_at=item.first_seen_at,
                last_seen_at=item.last_seen_at,
                addresses=[str(address) for address in item.addresses],
            )
            for item in asset.randomized
        ],
    )


def identity_out(named: inventory.Identity | None) -> IdentityOut | None:
    if named is None:
        return None
    return IdentityOut(
        source=named.source,
        source_name=inventory.name_of(named.source),
        state="identified" if named.state == "identified" else "unknown",
        reason="incident" if named.reason == "incident" else "asset",
        name=named.name,
        path=named.path,
        manufacturer=named.manufacturer,
        operating_system=named.operating_system,
        score=named.score,
        checked_at=named.checked_at,
    )


def profile_out(said: profiles.Profile | None) -> ProfileOut | None:
    return None if said is None else _said(said)


def _said(said: profiles.Profile) -> ProfileOut:
    return ProfileOut(
        kind=said.kind,
        kind_label=said.label,
        carries=said.carries,
        purpose=said.purpose,
        updated_at=said.updated_at,
        importance=cast(Importance, said.importance),
    )


def _out(found: inventory.Inventory, page: search.Page) -> AssetsOut:
    return AssetsOut(
        total=page.total,
        items=[asset_out(asset) for asset in page.assets],
        counts=CountsOut(
            all=page.counts.all,
            online=page.counts.online,
            recent=page.counts.recent,
            away=page.counts.away,
        ),
        suppliers=[
            SupplierOut(
                key=item.key,
                name=item.name,
                connected=item.connected,
                ways=list(item.ways),
                assets=page.facets.sources.get(item.key, 0),
            )
            for item in found.suppliers
        ],
        interfaces=[
            InterfaceChoice(
                id=item.id, name=item.name, assets=page.facets.interfaces.get(item.id, 0)
            )
            for item in found.networks
        ],
        new=page.facets.new,
        unidentified=page.facets.unidentified,
        watching_since=found.watching_since,
        outside=found.outside,
        kinds=[
            KindCount(key=kind.key, label=kind.label, count=page.facets.kinds[kind.key])
            for kind in profiles.KINDS
            if kind.key in page.facets.kinds
        ],
        unclassified=page.facets.unclassified,
    )


@router.get("")
def list_assets(
    found: KeptInventory,
    q: Annotated[
        str,
        Query(
            max_length=MAX_SEARCH,
            description="Words that each have to be in its name, maker, hardware address, "
            "an address or the name of an integration that lists it.",
        ),
    ] = "",
    state: Annotated[
        StatusName | None,
        Query(alias="status", description="Only those that are online, recent or away."),
    ] = None,
    source: Annotated[
        list[str] | None,
        Query(max_length=MAX_SOURCES, description="Listed by this integration. Repeat it."),
    ] = None,
    interface: Annotated[
        int | None, Query(ge=1, le=2**63 - 1, description="On this interface's networks.")
    ] = None,
    new: Annotated[bool, Query(description="Only those first listed in the last week.")] = False,
    unidentified: Annotated[bool, Query(description="Only those with no name or maker.")] = False,
    kind: Annotated[
        str | None,
        Query(
            pattern=KIND_PATTERN,
            description="Only those the owner said are this kind of thing, or `unclassified` for "
            "those they have not classified.",
        ),
    ] = None,
    sort: Annotated[Sort, Query()] = "recent",
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AssetsOut:
    """The assets that match, the ones listed most recently first unless asked for another
    order."""
    query = search.Query(
        text=q,
        status=state,
        sources=tuple(dict.fromkeys(source or [])),
        interface=interface,
        new=new,
        unidentified=unidentified,
        kind=kind,
        sort=sort,
    )
    return _out(found, search.search(found, query, limit=limit, offset=offset))


AssetKey = Annotated[
    str,
    Path(
        pattern=r"^(device|host)-[1-9][0-9]{0,18}$",
        description="An asset's key, such as device-12 or host-3.",
    ),
]


class AddressOut(BaseModel):
    """An address the asset has had, and whether it has it now."""

    address: str
    current: bool
    first_seen_at: AwareDatetime
    last_seen_at: AwareDatetime


class NetworkOut(BaseModel):
    """An interface whose networks hold one of the asset's addresses."""

    id: int
    name: str


class EventOut(BaseModel):
    """An event one of the asset's addresses was in, as the program that reported it saw it."""

    id: int
    occurred_at: AwareDatetime
    source: str
    source_name: str
    kind: str
    severity: SeverityName
    summary: str
    signature: str | None
    src_address: str | None
    src_port: int | None
    dst_address: str | None
    dst_port: int | None
    protocol: str | None
    # Whether the asset sent it, rather than the one it was sent to.
    outbound: bool


class PortOut(BaseModel):
    """A port at the far end of the asset's traffic with a peer."""

    port: int
    protocol: str | None
    events: int


class StandingOut(BaseModel):
    """What threat intelligence has kept of a peer. Nothing is asked of a service to show it."""

    # What it comes to: the owner's ruling where there is one, else what the service made of it.
    judgement: Judgement
    # What the service made of it, which a ruling does not change.
    reported: Judgement
    malicious: int
    suspicious: int
    engines: int
    owner: str | None
    country: str | None
    checked_at: AwareDatetime
    # The service whose answer it is, or none where only the owner has ruled.
    provider: Literal["virustotal", "otx", "greynoise"] | None
    # What the owner of the network ruled of the peer, and why, if they did.
    ruling: Literal["safe", "suspicious"] | None
    ruling_note: str | None


class PeerOut(BaseModel):
    """Another address the asset's traffic went to, or came from. ``internal`` is an address on a
    network of its own, which is never sent to a threat intelligence service, so it has no
    ``standing``. A public address with none has nothing kept yet."""

    address: str
    events: int
    last_seen_at: AwareDatetime
    ports: list[PortOut]
    internal: bool
    standing: StandingOut | None


class ReadingOut(BaseModel):
    """What was sent and received in a stretch of time, in bytes, or null if it was not measured."""

    at: AwareDatetime
    sent: float | None
    received: float | None


class TrafficOut(BaseModel):
    """The asset's traffic as ntopng measured it: the last day by the hour, the last week by the
    day, and the totals of each."""

    measured: bool
    hours: list[ReadingOut]
    days: list[ReadingOut]
    sent_day: float
    received_day: float
    sent_week: float
    received_week: float


class IncidentOut(BaseModel):
    """An incident one of the asset's addresses is in."""

    id: int
    title: str
    severity: SeverityName
    confidence: int
    status: str
    verdict: str | None
    last_seen_at: AwareDatetime
    signal_count: int
    sources: list[str]


class VerdictOut(BaseModel):
    """A verdict the owner gave about one of the asset's addresses."""

    id: int
    verdict: str
    address: str | None
    destination: str | None
    source: str | None
    signature: str | None
    note: str | None
    created_at: AwareDatetime


class AssetDetailOut(BaseModel):
    """One asset's page: everything AresGate knows of it."""

    asset: AssetOut
    networks: list[NetworkOut]
    addresses: list[AddressOut]
    events: list[EventOut]
    # How many events its addresses were in, in the last day and in the last week.
    events_day: int
    events_week: int
    talks_to: list[PeerOut]
    contacted_by: list[PeerOut]
    traffic: TrafficOut
    incidents: list[IncidentOut]
    verdicts: list[VerdictOut]


def _text(address: IPv4Address | IPv6Address | None) -> str | None:
    return None if address is None else str(address)


def _reading(item: Reading) -> ReadingOut:
    return ReadingOut(at=item.at, sent=item.sent, received=item.received)


def _total(readings: Sequence[Reading]) -> tuple[float, float]:
    """What was sent and received over some hours, counting nothing where it was not measured."""
    return (
        sum(item.sent or 0.0 for item in readings),
        sum(item.received or 0.0 for item in readings),
    )


def event_out(item: detail.EventSeen, mine: set[str]) -> EventOut:
    source = _text(item.src_address)
    return EventOut(
        id=item.id,
        occurred_at=item.occurred_at,
        source=item.source,
        source_name=inventory.name_of(item.source),
        kind=item.kind,
        severity=SEVERITY_NAMES[Severity(item.severity)],
        summary=item.summary,
        signature=item.signature,
        src_address=source,
        src_port=item.src_port,
        dst_address=_text(item.dst_address),
        dst_port=item.dst_port,
        protocol=item.protocol,
        outbound=source is not None and source in mine,
    )


def standing_out(standing: detail.Standing | None) -> StandingOut | None:
    """What threat intelligence kept of an address, as the pages show it."""
    if standing is None:
        return None
    return StandingOut(
        judgement=cast("Judgement", standing.judgement),
        reported=cast("Judgement", standing.reported),
        malicious=standing.malicious,
        suspicious=standing.suspicious,
        engines=standing.engines,
        owner=standing.owner,
        country=standing.country,
        checked_at=standing.checked_at,
        provider=cast("Literal['virustotal', 'otx', 'greynoise'] | None", standing.provider),
        ruling=cast("Literal['safe', 'suspicious'] | None", standing.ruling),
        ruling_note=standing.ruling_note,
    )


def _peer(item: detail.Peer) -> PeerOut:
    return PeerOut(
        address=str(item.address),
        events=item.events,
        last_seen_at=item.last_seen_at,
        ports=[
            PortOut(port=port.port, protocol=port.protocol, events=port.events)
            for port in item.ports
        ],
        internal=item.internal,
        standing=standing_out(item.standing),
    )


def _detail_out(found: detail.Detail) -> AssetDetailOut:
    mine = {str(address) for address in found.asset.addresses}
    sent_day, received_day = _total(found.traffic.hours[-detail.HOURS_PER_DAY :])
    sent_week, received_week = _total(found.traffic.hours)
    return AssetDetailOut(
        asset=asset_out(found.asset),
        networks=[NetworkOut(id=item.id, name=item.name) for item in found.networks],
        addresses=[
            AddressOut(
                address=str(item.address),
                current=item.current,
                first_seen_at=item.first_seen_at,
                last_seen_at=item.last_seen_at,
            )
            for item in found.addresses
        ],
        events=[event_out(item, mine) for item in found.events],
        events_day=found.events_day,
        events_week=found.events_week,
        talks_to=[_peer(item) for item in found.talks_to],
        contacted_by=[_peer(item) for item in found.contacted_by],
        traffic=TrafficOut(
            measured=found.traffic.measured,
            hours=[_reading(item) for item in found.traffic.hours[-detail.HOURS_PER_DAY :]],
            days=[_reading(item) for item in found.traffic.days],
            sent_day=sent_day,
            received_day=received_day,
            sent_week=sent_week,
            received_week=received_week,
        ),
        incidents=[
            IncidentOut(
                id=item.id,
                title=item.title,
                severity=SEVERITY_NAMES[Severity(item.severity)],
                confidence=item.confidence,
                status=item.status,
                verdict=item.verdict,
                last_seen_at=item.last_seen_at,
                signal_count=item.signal_count,
                sources=list(item.sources),
            )
            for item in found.incidents
        ],
        verdicts=[
            VerdictOut(
                id=item.id,
                verdict=item.verdict,
                address=_text(item.address),
                destination=item.destination,
                source=item.source,
                signature=item.signature,
                note=item.note,
                created_at=item.created_at,
            )
            for item in found.verdicts
        ],
    )


@router.get("/kinds")
def list_kinds() -> list[KindGroupOut]:
    """The kinds of asset the owner can pick from, in groups."""
    return [
        KindGroupOut(
            key=key,
            label=label,
            kinds=[
                KindOut(
                    key=kind.key,
                    label=kind.label,
                    group=kind.group,
                    carries=kind.carries,
                    importance=cast(Importance, weighing.PRESETS.get(kind.key, "normal")),
                    lowers=kind.key in weighing.LOW_KINDS,
                )
                for kind in profiles.KINDS
                if kind.group == key
            ],
        )
        for key, label in profiles.GROUPS
    ]


class ProfileIn(BaseModel):
    kind: Annotated[str, Field(pattern="^(" + "|".join(kind.key for kind in profiles.KINDS) + ")$")]
    purpose: Annotated[
        str | None,
        Field(
            max_length=profiles.MAX_PURPOSE,
            description="What it is for, in the owner's words: Dad's work laptop.",
        ),
    ] = None
    importance: Annotated[
        Importance,
        Field(description="How much it matters: normal, important or critical."),
    ] = "normal"


def _listed(db: Db, key: str) -> Asset:
    """The asset with that key, or a 404: an asset on the Internet side is not on the list."""
    found = next((item for item in inventory.load(db, utcnow()).assets if key in item.keys), None)
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no asset with that key.")
    return found


@router.put("/{key}/profile", responses={404: {"description": "There is no asset with that key."}})
def classify_asset(
    key: AssetKey,
    body: ProfileIn,
    auth: Annotated[SignedIn, Depends(signed_in)],
    request: Request,
    db: Db,
) -> ProfileOut:
    """Says what an asset is and what it is for. It is the owner's word and replaces what was
    said before."""
    # What is said of a device that made up several hardware addresses is kept for each of them,
    # as the threats weigh the addresses by the device they were seen with.
    asset = _listed(db, key)
    now = utcnow()
    kept = profiles.save(db, asset.key, body.kind, body.purpose, now, body.importance)
    for each in asset.keys[1:]:
        profiles.save(db, each, body.kind, body.purpose, now, body.importance)
    weighing.refresh(db)
    record_audit(
        db,
        request,
        Action.ASSET_CLASSIFIED,
        Outcome.SUCCESS,
        user=auth.user,
        detail={"asset": key, "kind": body.kind, "importance": body.importance},
    )
    db.commit()
    return _said(kept)


@router.delete(
    "/{key}/profile",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={404: {"description": "Nothing was said of that asset."}},
)
def unclassify_asset(
    key: AssetKey, auth: Annotated[SignedIn, Depends(signed_in)], request: Request, db: Db
) -> Response:
    """Takes back what was said of an asset."""
    asset = next((item for item in inventory.load(db, utcnow()).assets if key in item.keys), None)
    # Every key is cleared, so this counts them instead of stopping at the first that was.
    cleared = sum(profiles.clear(db, each) for each in (asset.keys if asset else (key,)))
    if not cleared:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Nothing was said of that asset.")
    weighing.refresh(db)
    record_audit(
        db,
        request,
        Action.ASSET_CLASSIFICATION_CLEARED,
        Outcome.SUCCESS,
        user=auth.user,
        detail={"asset": key},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{key}", responses={404: {"description": "There is no asset with that key."}})
def get_asset(key: AssetKey, db: Db, everything: KeptInventory) -> AssetDetailOut:
    """One asset's page: what the connected programs and AresGate's own records say of it. An
    asset on the Internet side has no page, as it is not on the list."""
    found = detail.load(db, key, utcnow(), everything)
    if found is None:
        raise HTTPException(status_code=404, detail="There is no asset with that key.")
    return _detail_out(found)
