"""The loop that asks each threat-intelligence service (VirusTotal, AlienVault OTX, GreyNoise)
about the internet addresses, domains and web addresses of recent incidents, one lookup at a time
and within that service's limits. It runs in the worker, beside the collectors. It asks a service
nothing until its connection has been tested and has worked, and nothing while the service's own
limit holds. Each
service is asked for what it has not answered yet, so a subject is asked of each of them once, and
again only when its kept answer is no longer fresh. New subjects and out-of-date answers take turns
(see ``candidates``).
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.config import Settings
from app.integrations import netguard, registry, service
from app.integrations.client import Recorder, Target
from app.integrations.netguard import AddressPolicy
from app.integrations.registry import ConnectionDef, IntegrationDef
from app.intel import budget, candidates, connection, greynoise, otx, store, virustotal
from app.intel.answers import Answer, Failed
from app.intel.subjects import Subject
from app.models import IntegrationConnection, utcnow

logger = logging.getLogger(__name__)

# How often the loop asks whether it may look one up. Its own lookups are spaced further apart by
# the access level (four minutes on the free key), so most of these checks find that it may not.
INTERVAL = timedelta(seconds=15)


@dataclass(frozen=True)
class Feed:
    """One service the loop asks: its integration, how to ask it, and the limits its settings
    choose."""

    name: str
    provider: str
    definition: IntegrationDef
    ask: Callable[[Target, Recorder, AddressPolicy, Subject, datetime], Awaitable[Answer]]
    level_of: Callable[[Mapping[str, str | int]], budget.Level]
    # What an answer says of the connection, kept on it: only VirusTotal's limits do.
    remember: Callable[[IntegrationConnection, Answer, datetime], None] | None = None
    # The service only takes IPv4 addresses.
    ipv4_only: bool = False
    # What a search may be about: an address, a domain, a web address.
    kinds: frozenset[str] = frozenset({"ip", "domain", "url"})

    @property
    def connection(self) -> ConnectionDef:
        return self.definition.connections[0]

    def refusal(self, subject: Subject) -> str | None:
        """Why the service isn't asked about a subject, in words for the person searching, or None
        when it is."""
        if subject.kind not in self.kinds:
            return f"{self.name} answers about {_ASKED[self.kinds]}, not {_KINDS[subject.kind]}."
        if self.ipv4_only and ":" in subject.host:
            return f"{self.name} only answers about IPv4 addresses."
        return None


_KINDS = {"ip": "IP addresses", "domain": "domains", "url": "web addresses"}
_ASKED = {
    frozenset({"ip"}): "IP addresses",
    frozenset({"ip", "domain"}): "IP addresses and domains",
}


VIRUSTOTAL = Feed(
    name="VirusTotal",
    provider=virustotal.PROVIDER,
    definition=registry.VIRUSTOTAL,
    ask=virustotal.ask,
    level_of=budget.level_of,
    remember=connection.remember,
)
ALIENVAULT_OTX = Feed(
    name="AlienVault OTX",
    provider=otx.PROVIDER,
    definition=registry.ALIENVAULT_OTX,
    ask=otx.ask,
    level_of=budget.otx_level_of,
    kinds=frozenset({"ip", "domain"}),
)
GREYNOISE = Feed(
    name="GreyNoise",
    provider=greynoise.PROVIDER,
    definition=registry.GREYNOISE,
    ask=greynoise.ask,
    level_of=budget.greynoise_level_of,
    ipv4_only=True,
    kinds=frozenset({"ip"}),
)
FEEDS: tuple[Feed, ...] = (VIRUSTOTAL, ALIENVAULT_OTX, GREYNOISE)
FEED_OF: dict[str, Feed] = {feed.provider: feed for feed in FEEDS}
# VirusTotal is the one a person searches by hand, so the pages that do speak of it alone.
DEFINITION = VIRUSTOTAL.definition
CONNECTION = VIRUSTOTAL.connection


def _start(
    new_session: Callable[[], Session], settings: Settings, feed: Feed, turns: dict[str, str]
) -> tuple[Target, Subject, int] | None:
    """Picks what to ask the service about, and keeps that a request is about to be made if the
    limits allow one now. Returns the connection to ask with, what is asked about and the lookup's
    id."""
    with new_session() as db:
        now = utcnow()
        store.prune(db, feed.provider, now)
        row = service.rows_for(db, feed.definition.key).get(feed.connection.key)
        if row is None or row.last_success_at is None:
            db.commit()
            return None
        # Looking for what to ask about reads many rows, so it waits until a lookup may go.
        level = feed.level_of(row.options)
        if budget.paused(db, feed.provider, now) is not None or budget.wait_for(
            db, feed.provider, level, now, background=True
        ):
            db.commit()
            return None
        found = candidates.next_turn(
            db,
            feed.provider,
            now,
            ipv4_only=feed.ipv4_only,
            kinds=feed.kinds,
            after=turns.get(feed.provider),
        )
        if found is None:
            db.commit()
            return None
        subject = found.subject
        try:
            target = service.load_target(db, settings, feed.definition, feed.connection, row)
            address, name = subject.recorded()
            lookup_id = budget.reserve(
                db,
                feed.provider,
                level,
                now,
                background=True,
                kind=subject.kind,
                address=address,
                subject=name,
            )
        except service.Incomplete, budget.Wait:
            db.commit()
            return None
        db.commit()
        turns[feed.provider] = found.whose
        return target, subject, lookup_id


def _finish(
    new_session: Callable[[], Session],
    feed: Feed,
    lookup_id: int,
    subject: Subject,
    answer: Answer,
    asked_at: datetime,
) -> None:
    with new_session() as db:
        store.finish(db, lookup_id, subject, answer, asked_at)
        row = service.rows_for(db, feed.definition.key).get(feed.connection.key)
        if row is not None and feed.remember is not None:
            feed.remember(row, answer, utcnow())
        db.commit()


async def lookup_once(
    new_session: Callable[[], Session],
    settings: Settings,
    recorder: Recorder,
    feed: Feed = VIRUSTOTAL,
    turns: dict[str, str] | None = None,
) -> bool:
    """Asks the service about one subject if the limits allow it, and keeps what came back.
    ``turns`` holds whose turn each service's last lookup was, and is updated. Returns whether a
    lookup was made."""
    turns = {} if turns is None else turns
    started = await asyncio.to_thread(_start, new_session, settings, feed, turns)
    if started is None:
        return False
    target, subject, lookup_id = started
    policy = service.policy_for(feed.connection, netguard.HOME_NETWORK)
    asked_at = utcnow()
    answer = await feed.ask(target, recorder, policy, subject, asked_at)
    if isinstance(answer, Failed):
        logger.info("A %s lookup didn't give a report: %s", feed.name, answer.message)
    await asyncio.to_thread(_finish, new_session, feed, lookup_id, subject, answer, asked_at)
    return True


async def run(
    new_session: Callable[[], Session],
    settings: Settings,
    recorder: Recorder,
    *,
    enabled: bool = True,
    interval: timedelta = INTERVAL,
) -> None:
    """Asks, waits, and asks again until cancelled. A failure is logged and tried again next time,
    because it must never stop the worker, and one service's failure doesn't hold up the other.
    When collecting is off nothing is asked."""
    turns: dict[str, str] = {}
    while True:
        if enabled:
            for feed in FEEDS:
                try:
                    await lookup_once(new_session, settings, recorder, feed, turns)
                except Exception:
                    logger.exception("Couldn't ask %s about an address", feed.name)
        await asyncio.sleep(interval.total_seconds())
