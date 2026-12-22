"""Wazuh's alerts, read from the indexer and kept as events.

In Wazuh 4 the manager writes every alert it raises to the indexer, one document in a daily
``wazuh-alerts-*`` index. ``POST /wazuh-alerts-*/_search`` with a query in its body answers with
``hits.hits``, each a document: its ``_id`` and the alert as ``_source``. The alert has the
``timestamp`` it was raised at (``2026-10-26T10:12:03.482+0000``), the ``rule`` that fired (its
``id``, a ``level`` from 0 to 16 and a ``description``), the ``agent`` it is about, and in
``data`` what the decoders found in the log line, such as the source address and port. The
manager's own API doesn't give alerts, so this is the only place to read them.

Read from Wazuh's documentation: the ``wazuh-alerts-*`` indices and their fields (Indexer
indices and the alerts index template, in the Wazuh repository's ``extensions/elasticsearch``),
the level table (Ruleset > Rules classification) and the search API (OpenSearch's ``_search`` with
a ``range`` query and ``sort``). The exact shape of ``data`` differs by decoder, so only the
address, port and protocol fields common to them are read.

Tried against OpenSearch 2.19.1 with its security plugin, which the Wazuh indexer is built on (not
against Wazuh's own build): a user with only the index permission ``read`` on ``wazuh-alerts-*``
can make this search, and gets 403 for the root page (``GET /``, which needs the cluster
permission ``cluster:monitor/main``), so nothing here may ask for more than the search. A user
the indexer doesn't know is a 401, and one without the permission a 403 whose body names it.

Wazuh 5 has no alerts. Its indexer's detection engine writes a *finding* for each event that
matches a rule, to the data streams ``wazuh-findings-v5-<category>``. A finding has the
``@timestamp`` it was made at, the rule in ``wazuh.rule`` (its ``id``, ``title``, ``level`` as a
word from ``informational`` to ``critical``, and MITRE techniques), the agent in ``wazuh.agent``
and the rest in the Elastic Common Schema (``source.ip``, ``destination.port``, ``user.name``,
``event.original`` for the log line). Which kind an indexer holds is found by asking (see
``probes.wazuh_alerts_search``), so there is no setting for the version. Read from Wazuh's
documentation at release 5.0 and the ``findings`` stream template in ``wazuh-indexer-plugins``
v5.0.0; not tried against a running Wazuh 5.

Each run asks for the newest alerts of the last half hour. That overlaps the runs before it,
which is harmless: an alert is stored once, by its document's id and time, and one that reached
the indexer late is still found."""

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Final

from app.collectors import traffic
from app.collectors.base import Collector, CollectorFailed, Context, Outcome
from app.collectors.wazuh import indexer
from app.events.event import NewEvent, Severity
from app.integrations import probes

PRODUCT = probes.WAZUH_INDEXER
SOURCE = "wazuh"
CONNECTION = "indexer"
# How far back each read looks, and how many of the newest alerts it keeps. A home network
# raises a few an hour.
WINDOW = timedelta(minutes=30)
LIMIT = 500
# The words Wazuh 5 rates a finding with, which are AresGate's own.
_FINDING_SEVERITY: Final = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


class Alerts(Collector):
    key = "wazuh-alerts"
    title = "Alerts"
    summary = (
        "Reads the alerts Wazuh has raised (Wazuh 5 calls them findings) every minute and keeps "
        "each as an event: the rule, how serious Wazuh rates it, the host it is about and the "
        "address it came from."
    )
    interval = timedelta(minutes=1)
    timeout = timedelta(minutes=1)
    integration = SOURCE
    connection = CONNECTION

    async def collect(self, context: Context) -> Outcome:
        hits, findings = await _hits(context)
        if findings:
            # A finding may not say the agent's address, which the manager's list does.
            events = parse_findings(hits, await context.save(indexer.listed))
        else:
            events = parse(hits)
        if hits and not events:
            raise CollectorFailed("It answered, but the alerts aren't in a form AresGate reads.")
        return Outcome(items=await context.record(events))


def _query(now: datetime, field: str) -> dict[str, object]:
    since = (now - WINDOW).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {
        "size": LIMIT,
        "sort": [{field: {"order": "desc"}}],
        "query": {"range": {field: {"gte": since}}},
    }


async def _hits(context: Context) -> tuple[list[object], bool]:
    """The newest hits, and whether they are Wazuh 5's findings."""
    searched = await probes.wazuh_alerts_search(
        context.client, context.target, partial(_query, context.now)
    )
    if bad := probes.indexer_problem(searched.reply):
        raise CollectorFailed(bad.message)
    answer = probes.as_object(searched.reply.json())
    found = probes.as_object(answer.get("hits")) if answer else None
    hits = probes.as_array(found.get("hits")) if found else None
    if hits is None:
        raise CollectorFailed(probes.unexpected(PRODUCT).message)
    return hits, searched.findings


def parse(hits: list[object]) -> list[NewEvent]:
    """The alerts that can be read as events, in the order given. A hit that isn't an object, or
    has no id, or no alert with a time that says its zone, is left out."""
    events: list[NewEvent] = []
    for hit in hits:
        document = probes.as_object(hit)
        if document is not None and (event := _event(document)) is not None:
            events.append(event)
    return events


def parse_findings(hits: list[object], listed: Mapping[str, indexer.Listed]) -> list[NewEvent]:
    """The findings that can be read as events, as ``parse`` does the alerts. ``listed`` is what
    the manager listed of the agents."""
    events: list[NewEvent] = []
    for hit in hits:
        document = probes.as_object(hit)
        if document is not None and (event := _finding(document, listed)) is not None:
            events.append(event)
    return events


def _moment(stamp: str) -> datetime | None:
    """Wazuh's time, such as ``2026-10-26T10:12:03.482+0000``. One that doesn't say its zone is
    no use, because the manager's own isn't known here."""
    try:
        parsed = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _object(entry: Mapping[str, object], key: str) -> Mapping[str, object]:
    return probes.as_object(entry.get(key)) or {}


def _event(document: Mapping[str, object]) -> NewEvent | None:
    identity = traffic.text(document, "_id")
    alert = probes.as_object(document.get("_source"))
    occurred_at = _moment(traffic.text(alert, "timestamp")) if alert else None
    if not identity or alert is None or occurred_at is None:
        return None
    rule, agent, data = _object(alert, "rule"), _object(alert, "agent"), _object(alert, "data")
    level = traffic.number(rule, "level")
    description = traffic.text(rule, "description")
    number = traffic.text(rule, "id")
    return NewEvent(
        source=SOURCE,
        connection=CONNECTION,
        kind="alert",
        severity=_severity(level),
        occurred_at=occurred_at,
        identity=(identity,),
        summary=_line(
            description,
            traffic.text(agent, "name"),
            f"rule {number}" if number else "",
            f"level {level}" if level is not None else "",
        ),
        signature=description or None,
        src_address=traffic.text(data, "srcip") or None,
        src_port=traffic.number(data, "srcport"),
        # An alert that names no destination is about the host that raised it.
        dst_address=traffic.text(data, "dstip") or traffic.text(agent, "ip") or None,
        dst_port=traffic.number(data, "dstport"),
        protocol=traffic.text(data, "protocol").lower() or None,
        raw=dict(alert),
    )


def _finding(
    document: Mapping[str, object], listed: Mapping[str, indexer.Listed]
) -> NewEvent | None:
    identity = traffic.text(document, "_id")
    finding = probes.as_object(document.get("_source"))
    occurred_at = _moment(traffic.text(finding, "@timestamp")) if finding else None
    if not identity or finding is None or occurred_at is None:
        return None
    wazuh = _object(finding, "wazuh")
    rule, agent = _object(wazuh, "rule"), _object(wazuh, "agent")
    host = _object(agent, "host")
    source, destination = _object(finding, "source"), _object(finding, "destination")
    title, level = traffic.text(rule, "title"), traffic.text(rule, "level").lower()
    name = traffic.text(agent, "name") or traffic.text(host, "hostname")
    known = listed.get(traffic.text(agent, "id"))
    return NewEvent(
        source=SOURCE,
        connection=CONNECTION,
        kind="alert",
        severity=_FINDING_SEVERITY.get(level, Severity.INFO),
        occurred_at=occurred_at,
        identity=(identity,),
        # A rule's id is a UUID here, which says nothing in a list.
        summary=_line(title, name, f"level {level}" if level else ""),
        signature=title or None,
        src_address=traffic.text(source, "ip") or None,
        src_port=traffic.number(source, "port"),
        # A finding that names no destination is about the host that raised it.
        dst_address=(
            traffic.text(destination, "ip")
            or _address(host.get("ip"))
            or (known.address if known else None)
        ),
        dst_port=traffic.number(destination, "port"),
        protocol=traffic.text(_object(finding, "network"), "transport").lower() or None,
        raw=dict(finding),
    )


def _address(value: object) -> str:
    """The first of a host's addresses, which the index may hold as one or as a list."""
    listed = probes.as_array(value)
    first = listed[0] if listed else value
    return first if isinstance(first, str) else ""


def _severity(level: int | None) -> Severity:
    """How serious AresGate treats a rule level, from Wazuh's table of them (Ruleset > Rules
    classification), which runs from 0 to 16. Up to 3 is information: ignored, low relevance, a
    low priority notification or a successful login. 4 to 6 are low priority and user errors and
    low relevance attacks. 7 to 10 are worth a look: a "bad word", a first time seen, an error
    from an invalid source, repeated user errors. 11 to 13 are an integrity warning and the
    events Wazuh calls high importance. 14 and up are its high importance security events,
    severe attacks and the maximum, which no rule of its own uses. The grouping is AresGate's:
    the table names the levels and doesn't say where one kind of response begins."""
    if level is None or level < 4:
        return Severity.INFO
    if level < 7:
        return Severity.LOW
    if level < 11:
        return Severity.MEDIUM
    return Severity.HIGH if level < 14 else Severity.CRITICAL


def _line(description: str, agent: str, *facts: str) -> str:
    """One line for a list: ``sshd: authentication failed on web1 (rule 5760, level 5)``."""
    head = description or "Alert"
    if agent:
        head = f"{head} on {agent}"
    said = ", ".join(fact for fact in facts if fact)
    return f"{head} ({said})" if said else head
