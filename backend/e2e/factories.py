"""Makes extra records on demand, for a test that needs more than the baseline holds.

Each factory fills in whatever it isn't given, so a test only names what it cares about. They
work on any session, so the backend's own tests can use them too.
"""

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Any, Literal, NamedTuple
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import baselines as baselines_module
from app.baselines import traffic as traffic_baselines
from app.collectors import registry
from app.collectors.base import Collector
from app.config import Settings
from app.devices.sighting import NewHost, NewSighting
from app.devices.store import record as record_devices
from app.devices.store import record_hosts
from app.events.event import NewEvent, Severity
from app.events.store import record as record_events
from app.incidents import engine as incident_engine
from app.incidents.episode import block_of_subject
from app.metrics.sample import NewSample
from app.metrics.store import record as record_samples
from app.models import (
    AiCall,
    AiTriage,
    CollectorHealth,
    Incident,
    IncidentFamily,
    Interface,
    InterfaceFeed,
    KnownDestination,
    MetricSeries,
    ReviewFeedback,
    ReviewSettings,
    SystemInfo,
    TrafficBaseline,
    User,
    VerdictRule,
)
from app.probes import learning
from app.security import passwords
from app.security.accounts import normalize_username
from app.threats import calls, chains, drift, families

DEFAULT_VALUE = "an e2e value"
DEFAULT_PASSWORD = "an e2e password for testing"  # nosec B105: made up, for test accounts


def system_info(
    session: Session, *, key: str | None = None, value: str = DEFAULT_VALUE
) -> SystemInfo:
    row = SystemInfo(key=key or f"factory-{uuid4().hex[:8]}", value=value)
    session.add(row)
    session.flush()
    return row


def account(
    session: Session, *, username: str | None = None, password: str = DEFAULT_PASSWORD
) -> User:
    user = User(
        username=normalize_username(username or f"factory-{uuid4().hex[:8]}"),
        password_hash=passwords.hash_password(password),
    )
    session.add(user)
    session.flush()
    return user


# Where the alerts of `activity` say they came from, one after the other.
_ALERT_SOURCES = ("wazuh", "opnsense", "ntopng")
# How often the interfaces' counters are read, and how far back.
_READ_EVERY = timedelta(minutes=5)
_READINGS = 37


class Recorded(NamedTuple):
    """How much `activity` stored."""

    alerts: int
    blocked: int
    samples: int
    devices: int
    collectors: int


CollectorState = Literal["waiting", "ok", "problem", "late"]


class Repeated(NamedTuple):
    """One alert that a program keeps reporting: that many of it, from a few addresses to a few
    others, half a minute apart."""

    source: str
    signature: str
    severity: Severity
    times: int


def activity(
    session: Session,
    settings: Settings,
    now: datetime,
    *,
    alerts: Mapping[Severity, int],
    blocked: Mapping[str, int],
    traffic: Mapping[str, float],
    devices: int,
    collectors: Sequence[CollectorState],
    repeated: Sequence[Repeated] = (),
) -> Recorded:
    """Stores what the dashboard shows, as of ``now`` and the hours before it: that many alerts
    of each severity (from Wazuh, OPNsense and ntopng in turn, a few minutes apart, the most
    serious first), that many connections the firewall refused from each address, a steady
    speed in megabits a second for each interface of the firewall over the last three hours,
    that many devices seen for the first time half an hour ago, a collector of the firewall
    in each of the states given, and the alerts that a program keeps reporting (``repeated``)."""
    events = [
        _alert(severity, number, now)
        for number, severity in enumerate(
            (level for level, count in sorted(alerts.items(), reverse=True) for _ in range(count)),
            start=1,
        )
    ]
    events += [_repeat(item, number, now) for item in repeated for number in range(item.times)]
    refused = [
        _refusal(address, number, now)
        for address, count in blocked.items()
        for number in range(count)
    ]
    samples = [
        sample
        for interface, megabits in traffic.items()
        for sample in _readings(interface, megabits, now)
    ]
    sightings = [_sighting(number, now) for number in range(devices)]
    record_events(session, settings, [*events, *refused], now)
    record_samples(session, settings, samples, now)
    record_devices(session, sightings, now, source="opnsense", via="arp")
    jobs = _FIREWALL_JOBS[: len(collectors)]
    rows = [_collector(job, state, now) for job, state in zip(jobs, collectors, strict=True)]
    session.add_all(rows)
    return Recorded(len(events), len(refused), len(samples), len(sightings), len(rows))


# The jobs that read from a firewall, which `activity` gives a record of how each is doing.
_FIREWALL_JOBS = [item for item in registry.COLLECTORS if item.reads("opnsense", "api")]


def _collector(job: Collector, state: CollectorState, now: datetime) -> CollectorHealth:
    """A collector's record as it is in that state: not run yet, working, failed on its last
    run, or not run for much longer than it should."""
    row = CollectorHealth(
        collector=job.key,
        integration="opnsense",
        connection="api",
        interval_seconds=int(job.interval.total_seconds()),
    )
    if state == "waiting":
        return row
    ran = now - (timedelta(hours=1) if state == "late" else timedelta(minutes=1))
    row.last_started_at = row.last_finished_at = row.last_success_at = ran
    row.last_duration_ms = 120
    row.next_run_at = ran + job.interval
    if state == "problem":
        row.consecutive_failures = 1
        row.last_error = "The firewall didn't answer."
    return row


def _alert(severity: Severity, number: int, now: datetime) -> NewEvent:
    return NewEvent(
        source=_ALERT_SOURCES[number % len(_ALERT_SOURCES)],
        connection="e2e",
        kind="alert",
        severity=severity,
        occurred_at=now - timedelta(minutes=4 * number),
        identity=(f"e2e-alert-{number}",),
        summary=f"{severity.name.capitalize()} alert {number}",
        signature=f"e2e.{severity.name.lower()}",
        src_address="198.51.100.20",
        dst_address="192.168.1.20",
    )


def _repeat(item: Repeated, number: int, now: datetime) -> NewEvent:
    """The ``number``th time a program reported the same alert, from one of three addresses to one
    of five."""
    return NewEvent(
        source=item.source,
        connection="e2e",
        kind="alert",
        severity=item.severity,
        occurred_at=now - timedelta(seconds=30 * (number + 1)),
        identity=(f"e2e-repeated-{item.source}-{item.signature}-{number}",),
        summary=f"{item.signature} {number + 1}",
        signature=item.signature,
        src_address=f"198.51.100.{20 + number % 3}",
        dst_address=f"192.168.1.{20 + number % 5}",
    )


def _refusal(address: str, number: int, now: datetime) -> NewEvent:
    return NewEvent(
        source="opnsense",
        connection="api",
        kind="firewall",
        severity=Severity.LOW,
        occurred_at=now - timedelta(minutes=3 * (number + 1)),
        identity=(f"e2e-refused-{address}-{number}",),
        summary=f"Blocked from {address}",
        src_address=address,
    )


def _readings(interface: str, megabits: float, now: datetime) -> list[NewSample]:
    """The counters of an interface, read every five minutes, rising so that it received
    ``megabits`` a second and sent a quarter of that."""
    received_per_second = megabits * 1_000_000 / 8
    readings: list[NewSample] = []
    for number in range(_READINGS):
        at = now - _READ_EVERY * (_READINGS - 1 - number)
        elapsed = (_READ_EVERY * number).total_seconds()
        for name, rate in (
            ("interface.bytes_in", received_per_second),
            ("interface.bytes_out", received_per_second / 4),
        ):
            readings.append(
                NewSample(
                    source="opnsense",
                    connection="api",
                    name=name,
                    value=1_000_000_000 + rate * elapsed,
                    sampled_at=at,
                    labels={"interface": interface},
                )
            )
    return readings


def _sighting(number: int, now: datetime) -> NewSighting:
    return NewSighting(
        mac=f"02:00:00:00:00:{number + 1:02x}",
        seen_at=now - timedelta(minutes=30),
        address=ip_address(f"192.168.1.{number + 10}"),
        hostname=f"e2e-device-{number + 1}",
    )


# Public addresses for attackers, in turn: the documentation ranges are not outside the network
# as far as the engine is concerned.
_ATTACKERS = ("93.184.216.34", "8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222")
# What the programs that saw an attack call themselves, and how each reports a signal.
_CONNECTIONS = {"wazuh": "indexer", "opnsense": "api", "crowdsec": "lapi", "ntopng": "api"}
IncidentStatusName = Literal["open", "investigating", "resolved", "dismissed"]


class IncidentSpec(NamedTuple):
    """An attack for `incidents` to store: what the programs saw of it, and when."""

    # Where it came from; the next of a few public addresses when None.
    address: str | None = None
    severity: Severity = Severity.HIGH
    # Who saw it, in turn: the signals are shared between them.
    programs: Sequence[str] = ("wazuh",)
    signals: int = 1
    # Whether CrowdSec banned the address afterwards, and the time it said was left of the ban
    # when it was first read (a Go duration; none given when empty).
    ban: bool = False
    ban_left: str = "3h59m12s"
    # How many times the firewall turned the address away before the ban and after it, and how
    # many alerts Suricata stopped.
    blocks: int = 0
    blocks_after_ban: int = 0
    dropped: int = 0
    # How long ago the last signal was.
    minutes_ago: int = 10
    # The device on the network that was attacked, and what it is called when it is known.
    device: str = "192.168.1.20"
    device_name: str | None = None
    status: IncidentStatusName = "open"
    # How many days nothing has touched it, whatever the signals say: the engine only reads the
    # last day, so an old incident can only be made by moving it back once it is filed.
    idle_days: int = 0
    # A bot sweeping the network: every signal is a port scan, from the address and this many of
    # its neighbours in turn (they must stay in the address's /24), over as many bursts.
    neighbours: int = 0
    waves: int = 1
    # The ports the signals touch, in turn; only the ssh port when empty.
    ports: Sequence[int] = ()
    scan: bool = False
    # What the scanner went on to do: try an exploit, and a sign that it worked. Either makes the
    # incident more than scanning (a chain of stages), which is never background.
    exploit: bool = False
    compromise: bool = False
    # A second program that reports every alert a couple of seconds after the first, as the same
    # thing seen twice.
    twin: str | None = None
    # Whether the device sent the signals to the address, as a camera calls its cloud, rather than
    # the address sending them to the device.
    outbound: bool = False
    # Whether each program gives what it knows besides the basics (the rule's groups and its
    # MITRE technique, the host an alert was about, the traffic), as the real ones do.
    detailed: bool = False
    # Whether the firewall's record also holds what was said on the wire: a certificate a camera
    # signed itself, a plain web request with a login in its headers, a name looked up. Needs
    # ``detailed``.
    wire: bool = False
    # A CVE the alerts name in their summaries, as a scanner's or Wazuh's do.
    cve: str | None = None


class IncidentsRecorded(NamedTuple):
    """How much `incidents` stored."""

    signals: int
    incidents: int


def incidents(
    session: Session, settings: Settings, now: datetime, specs: Sequence[IncidentSpec]
) -> IncidentsRecorded:
    """Stores the alerts of each attack the way the programs would have, a few minutes apart
    and ending ``minutes_ago`` before ``now``, a device for each that has a name, and runs the
    engine that files them into incidents, as the worker does every half minute."""
    events: list[NewEvent] = []
    sightings: list[NewSighting] = []
    addresses = [
        spec.address or _ATTACKERS[number % len(_ATTACKERS)] for number, spec in enumerate(specs)
    ]
    for number, (spec, address) in enumerate(zip(specs, addresses, strict=True)):
        events.extend(_attack(number, address, spec, now))
        if spec.device_name:
            sightings.append(
                NewSighting(
                    mac=f"02:00:00:00:10:{number + 1:02x}",
                    seen_at=now - timedelta(hours=1),
                    address=ip_address(spec.device),
                    hostname=spec.device_name,
                    vendor="E2E Devices",
                )
            )
    # Stored a minute ago, so that the engine reads them as settled.
    record_events(session, settings, events, now - timedelta(minutes=1))
    record_devices(session, sightings, now, source="opnsense", via="arp")
    session.flush()
    incident_engine.correlate(session, now)
    families.assign(session)
    chains.link(session, now)
    session.flush()
    for spec, address in zip(specs, addresses, strict=True):
        if spec.status != "open":
            row = session.scalars(select(Incident).where(Incident.subject == address)).one()
            row.status = spec.status
            row.status_changed_at = now
        if spec.idle_days:
            row = session.scalars(select(Incident).where(Incident.subject == address)).one()
            row.last_seen_at = now - timedelta(days=spec.idle_days)
            row.first_seen_at = min(row.first_seen_at, row.last_seen_at)
    return IncidentsRecorded(len(events), len(specs))


# How far apart the signals of a burst are, and how much quiet there is between two bursts: more
# than the engine's quarter of an hour, and less than any gap that would start another incident.
_STEP = timedelta(minutes=4)
_QUIET = timedelta(minutes=40)


def _attack(number: int, address: str, spec: IncidentSpec, now: datetime) -> list[NewEvent]:
    """The signals of one attack: the first and worst as serious as asked, the rest a level or
    two below, then the ban. A scan is all one kind of signal, spread as asked."""
    last = now - timedelta(minutes=spec.minutes_ago)
    # The signals are shared between the bursts, the last of which ends at ``last``.
    per_wave = -(-spec.signals // spec.waves)
    gap = _STEP * (per_wave - 1) + _QUIET
    events: list[NewEvent] = []
    for signal in range(spec.signals):
        program = spec.programs[signal % len(spec.programs)]
        wave, place = divmod(signal, per_wave)
        later_waves = (spec.signals - 1) // per_wave - wave
        later_in_wave = min(per_wave, spec.signals - wave * per_wave) - 1 - place
        source = str(ip_address(address) + signal % (spec.neighbours + 1))
        sender, target = (spec.device, source) if spec.outbound else (source, spec.device)
        port = spec.ports[signal % len(spec.ports)] if spec.ports else 22
        # The first is the strongest; the others are medium, or low once that is the strongest.
        severity = spec.severity if signal == 0 else min(spec.severity, Severity.MEDIUM)
        reported = NewEvent(
            source=program,
            connection=_CONNECTIONS.get(program, "e2e"),
            kind="alert",
            severity=severity,
            occurred_at=last - gap * later_waves - _STEP * later_in_wave,
            identity=(f"e2e-incident-{number}-{signal}",),
            summary=f"{program.capitalize()} saw {source} try ssh"
            + (f" ({spec.cve})" if spec.cve else ""),
            signature="ET SCAN Potential SSH Scan"
            if spec.scan or signal > 0
            else "Brute force on ssh",
            src_address=sender,
            src_port=40_000 + signal,
            dst_address=target,
            dst_port=port,
            protocol="tcp",
            raw=_record(program, target, port, sender, wire=spec.wire) if spec.detailed else None,
        )
        events.append(reported)
        if spec.twin:
            events.append(_twin(reported, spec.twin, f"e2e-incident-{number}-{signal}-twin"))
    # Where it went on: at the device from the address, or, for a device that calls out, from the
    # device to the address (see ``IncidentSpec.outbound``).
    went_from, went_to = (spec.device, address) if spec.outbound else (address, spec.device)
    for step, (words, severity, port) in enumerate(_WENT_ON):
        if (spec.exploit, spec.compromise)[step]:
            events.append(
                NewEvent(
                    source=spec.programs[0],
                    connection=_CONNECTIONS.get(spec.programs[0], "e2e"),
                    kind="alert",
                    severity=severity,
                    occurred_at=last + timedelta(seconds=step + 1),
                    identity=(f"e2e-incident-{number}-went-on-{step}",),
                    summary=f"{words}: {went_from} to {went_to}:{port}",
                    signature=words,
                    src_address=went_from,
                    src_port=41_000 + step,
                    dst_address=went_to,
                    dst_port=port,
                    protocol="tcp",
                )
            )
    banned_at = last + timedelta(seconds=30)
    if spec.ban:
        events.append(_ban(number, address, spec.ban_left, banned_at))
    events.extend(
        _turned_away(number, address, "before", last - timedelta(seconds=10 * (place + 1)), place)
        for place in range(spec.blocks)
    )
    events.extend(
        _turned_away(
            number, address, "after", banned_at + timedelta(seconds=15 * (place + 1)), place
        )
        for place in range(spec.blocks_after_ban)
    )
    events.extend(
        _stopped(number, address, spec.device, last - timedelta(seconds=5 * (place + 1)), place)
        for place in range(spec.dropped)
    )
    return events


# What a scanner goes on to do, in the order of IncidentSpec's flags: the words, how serious, and
# the port.
_WENT_ON = (
    ("ET EXPLOIT Apache Log4j RCE Attempt (CVE-2021-44228)", Severity.HIGH, 8080),
    ("ET MALWARE Cobalt Strike Beacon Observed", Severity.CRITICAL, 443),
)


def _twin(event: NewEvent, program: str, identity: str) -> NewEvent:
    """The same alert as another program reports it, a couple of seconds later."""
    return replace(
        event,
        source=program,
        connection=_CONNECTIONS.get(program, "e2e"),
        occurred_at=event.occurred_at + timedelta(seconds=2),
        identity=(identity,),
        summary=f"{program.capitalize()} saw {event.src_address} try ssh",
        raw=_record(program, str(event.dst_address), event.dst_port or 22, str(event.src_address))
        if event.raw is not None
        else None,
    )


_WIRE: dict[str, object] = {
    "tls": {
        "subject": "CN=cloud.example.net",
        "issuerdn": "CN=cloud.example.net",
        "sni": "cloud.example.net",
        "version": "TLSv1.2",
        "serial": "00:AB:12",
        "fingerprint": "5d:41:0e:7a",
        "notbefore": "2025-01-01T00:00:00",
        "notafter": "2035-01-01T00:00:00",
        "ja3": {"hash": "e7d705a3286e19ea42f587b344ee6865"},
    },
    "http": {
        "http_method": "POST",
        "hostname": "api.example.net",
        "url": "/v1/login",
        "http_user_agent": "camera-firmware/2.1",
        "http_content_type": "application/json",
        "status": 200,
        "request_headers": [
            {"name": "Host", "value": "api.example.net"},
            {"name": "Authorization", "value": "Basic Y2FtZXJhOnNlY3JldA=="},
        ],
    },
    "dns": {
        "rrname": "cloud.example.net",
        "rrtype": "A",
        "rcode": "NOERROR",
        "answers": [{"rdata": "192.0.2.80"}],
    },
}


def _record(
    program: str, device: str, port: int, sender: str, *, wire: bool = False
) -> dict[str, object]:
    """What a program's own record of an ssh alert holds, in the shape that program gives it
    (see app/incidents/evidence.py). ``sender`` is the address the flow came from. With ``wire``
    the firewall's also holds what Suricata read of the connection (a certificate, a request)."""
    if program == "wazuh":
        return {
            "rule": {
                "id": "5760",
                "level": 5,
                "firedtimes": 12,
                "groups": ["syslog", "sshd", "authentication_failed"],
                "pci_dss": ["10.2.4", "10.2.5"],
                "mitre": {
                    "id": ["T1110"],
                    "tactic": ["Credential Access"],
                    "technique": ["Brute Force"],
                },
            },
            "agent": {"id": "001", "name": "web-server", "ip": device},
            "decoder": {"name": "sshd"},
            "location": "/var/log/auth.log",
            "full_log": f"sshd[812]: Failed password for root from 203.0.113.9 port {port}",
            "data": {"srcuser": "root"},
            "GeoLocation": {"country_name": "Netherlands"},
        }
    if program == "opnsense":
        return {
            "alert_sid": "2001219",
            "alert_gid": "1",
            "alert_rev": "20",
            "alert_action": "allowed",
            "alert_category": "Attempted Information Leak",
            "app_proto": "ssh",
            "in_iface": "igc0",
            "flow": {
                "pkts_toserver": 14,
                "pkts_toclient": 9,
                "bytes_toserver": 2210,
                "bytes_toclient": 1320,
            },
            "payload_printable": "SSH-2.0-libssh_0.9.6",
            **(_WIRE if wire else {}),
        }
    return {
        "alert_id": {"value": 12, "label": "Scan attacker"},
        "score": {"value": 100},
        "severity": {"label": "<i class='fas fa-info-circle'></i> ", "value": 5},
        "l7_proto": {"value": 92, "label": "TCP:SSH", "l7_label": "SSH"},
        "cli_name": {"value": "scanner.example.net"},
        "cli_ip": {
            "ip": sender,
            "label": sender,
            "country": "NL",
            "location": "remote",
            "blacklisted": "1",
        },
        "srv_ip": {
            "ip": device,
            "name": "web-server",
            "location": "local",
            "blacklisted": "0",
        },
        "cli_port": {"label": "40000", "value": "40000"},
        "srv_port": {"label": "ssh", "value": str(port)},
        "proto": {"label": "TCP", "value": "6"},
        "duration": 61,
        "total_bytes": {
            "bytes_sent": 3300,
            "bytes_rcvd": 1120,
            "total_bytes": 4420,
            "total_packets": 40,
        },
        "description": {"descr": "Many failed logins in a short time [score 100]"},
        "community_id": {"value": "1:wuAD1nbZujmJpN7Q+jmNBESaYLc="},
    }


def _ban(number: int, address: str, left: str, at: datetime) -> NewEvent:
    """CrowdSec's ban of an address, as its collector keeps it: dated by the minute it was read."""
    return NewEvent(
        source="crowdsec",
        connection="lapi",
        kind="decision",
        severity=Severity.LOW,
        occurred_at=at,
        identity=(f"e2e-incident-{number}-ban",),
        summary=f"Ban {address} for {left}: crowdsecurity/ssh-bf" if left else f"Ban {address}",
        signature="crowdsecurity/ssh-bf",
        src_address=address,
        raw={
            "id": number + 1,
            "origin": "crowdsec",
            "type": "ban",
            "scope": "Ip",
            "value": address,
            "scenario": "crowdsecurity/ssh-bf",
            **({"duration": left} if left else {}),
        },
    )


def _turned_away(number: int, address: str, when: str, at: datetime, place: int) -> NewEvent:
    return NewEvent(
        source="opnsense",
        connection="api",
        kind="firewall",
        severity=Severity.LOW,
        occurred_at=at,
        identity=(f"e2e-incident-{number}-block-{when}-{place}",),
        summary=f"Blocked tcp {address}",
        src_address=address,
        protocol="tcp",
    )


def _stopped(number: int, address: str, device: str, at: datetime, place: int) -> NewEvent:
    """An alert that Suricata stopped, as the firewall's collector keeps it."""
    return NewEvent(
        source="opnsense",
        connection="api",
        kind="alert",
        severity=Severity.LOW,
        occurred_at=at,
        identity=(f"e2e-incident-{number}-dropped-{place}",),
        summary=f"ET SCAN Potential SSH Scan (blocked): tcp {address} to {device}:22",
        signature="ET SCAN Potential SSH Scan",
        src_address=address,
        dst_address=device,
        dst_port=22,
        protocol="tcp",
        raw={"alert_action": "blocked"},
    )


class EventSpec(NamedTuple):
    """An event for `events` to store, as a program would have reported it."""

    source: str = "opnsense"
    connection: str | None = None
    kind: str = "firewall"
    severity: Severity = Severity.INFO
    summary: str = "Blocked tcp"
    signature: str | None = None
    src_address: str | None = None
    src_port: int | None = None
    dst_address: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    # The port it came in on, in the program's own name for it.
    iface: str | None = None
    # How long ago the last of them happened.
    seconds_ago: int = 60
    # The program's own record of it, when it has one.
    raw: Mapping[str, Any] | None = None
    # How many to make, that far apart (the first of them the oldest).
    repeat: int = 1
    every_seconds: int = 30


def events(session: Session, settings: Settings, now: datetime, specs: Sequence[EventSpec]) -> int:
    """Stores events as of now, for the Logs page to show, and returns how many. They are not
    filed into incidents."""
    stored: list[NewEvent] = []
    for number, spec in enumerate(specs):
        for place in range(spec.repeat):
            behind = spec.every_seconds * (spec.repeat - 1 - place)
            stored.append(
                NewEvent(
                    source=spec.source,
                    connection=spec.connection or _CONNECTIONS.get(spec.source, "e2e"),
                    kind=spec.kind,
                    severity=spec.severity,
                    occurred_at=now - timedelta(seconds=spec.seconds_ago + behind),
                    identity=(f"e2e-event-{number}-{place}",),
                    summary=spec.summary,
                    signature=spec.signature,
                    src_address=spec.src_address,
                    src_port=spec.src_port,
                    dst_address=spec.dst_address,
                    dst_port=spec.dst_port,
                    protocol=spec.protocol,
                    iface=spec.iface,
                    raw=spec.raw,
                )
            )
    record_events(session, settings, stored, now)
    return len(stored)


class VerdictSpec(NamedTuple):
    """A verdict for `verdicts` to give: what it says and what it is about."""

    verdict: Literal["not_suspicious", "low_priority", "threat"]
    address: str | None = None
    source: str | None = None
    signature: str | None = None
    note: str | None = None
    destination: str | None = None
    # Given by the AI, 91 sure, rather than by the owner.
    by_ai: bool = False
    # For one the AI gave: the address of the incident it was reading.
    incident: str | None = None


def verdicts(session: Session, specs: Sequence[VerdictSpec]) -> int:
    """Gives the verdicts the way the Settings page does, and judges the incidents that are
    there by them, so that the order a test makes incidents and verdicts in doesn't matter."""
    for spec in specs:
        read = (
            session.scalars(select(Incident.id).where(Incident.subject == spec.incident)).first()
            if spec.incident
            else None
        )
        session.add(
            VerdictRule(
                verdict=spec.verdict,
                address=ip_address(spec.address) if spec.address else None,
                destination=ip_network(spec.destination) if spec.destination else None,
                source=spec.source,
                signature=spec.signature,
                note=spec.note,
                given_by="ai" if spec.by_ai else "owner",
                ai_confidence=91 if spec.by_ai else None,
                ai_provider="anthropic" if spec.by_ai else None,
                ai_model="claude-haiku-5-5" if spec.by_ai else None,
                ai_incident_id=read if spec.by_ai else None,
            )
        )
    session.flush()
    incident_engine.reapply(session)
    return len(specs)


class DecisionSpec(NamedTuple):
    """A decision of the AI for `decisions` to make, about the incident of an address (or the kind
    it is of), and where the owner's review of it stands."""

    address: str
    # What it is about: the one incident, or the kind of incident (family) it is of.
    subject: Literal["incident", "family"] = "family"
    ai_class: Literal["compromise", "attack", "probe", "noise", "unclear"] = "probe"
    confidence: int = 90
    review: Literal["pending", "auto", "agreed", "disagreed"] = "pending"
    # What the AI said of it, in a line.
    headline: str = "Routine scanning from the internet."
    # Whether its incidents are different now from when it was judged (a kind only).
    changed: bool = False
    # What the AI says the owner should do about an incident it read: it is nothing. (An incident
    # only.)
    verdict: Literal["not_suspicious", "low_priority"] | None = None


def decisions(session: Session, now: datetime, specs: Sequence[DecisionSpec]) -> int:
    """Records what an AI decided of incidents that are there, as it would have, and tells the
    incidents what they come to, so that a decision counts only as its review says."""
    made = 0
    for spec in specs:
        found = session.scalars(
            select(Incident).where(Incident.subject == spec.address).limit(1)
        ).first()
        if found is None:
            continue
        if spec.subject == "family":
            family = session.scalars(
                select(IncidentFamily).where(IncidentFamily.id == found.family_id)
            ).one()
            family.ai_class = spec.ai_class
            family.ai_confidence = spec.confidence
            family.ai_reason = spec.headline
            family.judged_at = now
            family.provider = "anthropic"
            family.model = "claude-haiku-5-5"
            family.review = spec.review
            family.reviewed_at = now if spec.review in ("agreed", "disagreed") else None
            if spec.changed:
                # Judged when its incidents were like nothing, so that what they are like now is
                # what changed, which is what the worker finds too.
                like = drift.profiles(session, [family.id]).get(family.id, drift.Profile())
                family.judged_profile = drift.Profile().as_json()
                family.changes = drift.compare(drift.Profile(), like) or None
                family.changed_at = now
                family.drift_checked_at = now
        else:
            session.merge(
                AiTriage(
                    incident_id=found.id,
                    read_at=now,
                    signals_read=found.signal_count,
                    classification=spec.ai_class,
                    confidence=spec.confidence,
                    headline=spec.headline,
                    story=f"{spec.headline} Nothing else stands out in what was sent.",
                    checks=[],
                    observations=[],
                    verdict=spec.verdict,
                    verdict_reason=spec.headline if spec.verdict else None,
                    provider="anthropic",
                    model="claude-haiku-5-5",
                    review=spec.review,
                    reviewed_at=now if spec.review in ("agreed", "disagreed") else None,
                )
            )
        if spec.review in ("agreed", "disagreed"):
            # An answer was given, so it is on record as one, for how often the owner agrees.
            session.add(
                ReviewFeedback(
                    created_at=now,
                    subject=spec.subject,
                    subject_id=found.family_id if spec.subject == "family" else found.id,
                    title=spec.headline[:200],
                    ai_class=spec.ai_class,
                    ai_confidence=spec.confidence,
                    answer="agree" if spec.review == "agreed" else "disagree",
                )
            )
        made += 1
    session.flush()
    calls.sync(session)
    return made


class ScannerSpec(NamedTuple):
    """What AresGate has learned of an address that scanned, for `scanners` to keep."""

    address: str
    status: str = "scanner"
    scans: int = 7
    days: int = 4
    ports: int = 33
    others: int = 0
    escalations: int = 0
    owner_call: str | None = None
    internet_scanner: bool = False


def scanners(session: Session, now: datetime, specs: Sequence[ScannerSpec]) -> int:
    """Keeps what is learned of each address as a scanner, and flags the incidents of the ones
    that are, as the worker's pass does."""
    for spec in specs:
        row = learning.new_source(
            spec.address,
            block_of_subject(spec.address),
            now - timedelta(days=spec.days),
            now - timedelta(minutes=10),
            now,
        )
        row.status = spec.status
        row.reason = f"Set up by the test harness as {spec.status}."
        row.scans = spec.scans
        row.days = spec.days
        row.ports = spec.ports
        row.others = spec.others
        row.escalations = spec.escalations
        row.escalated_at = now - timedelta(hours=1) if spec.escalations else None
        row.owner_call = spec.owner_call
        row.internet_scanner = spec.internet_scanner
        session.merge(row)
    session.flush()
    learning.refresh(session, [spec.address for spec in specs])
    return len(specs)


def review_settings(session: Session, mode: str, auto_from: int, learn: bool) -> None:
    """Sets how much of what the AI decides waits for the owner, as the Review settings page
    does."""
    row = session.get(ReviewSettings, 1) or ReviewSettings(id=1)
    row.mode = mode
    row.auto_from = auto_from
    row.learn = learn
    session.merge(row)
    session.flush()


class CallSpec(NamedTuple):
    """A request to an AI provider for `ai_calls` to record, as the gateway would have."""

    purpose: str = "triage"
    about: str | None = None
    provider: str = "anthropic"
    model: str = "claude-haiku-5-5"
    ok: bool = True
    input_tokens: int = 1200
    output_tokens: int = 300
    cached_tokens: int = 0
    # Millionths of a US dollar; None for a call whose price is not known.
    cost_micros: int | None = 1_500
    # How long ago, counting from now.
    hours_ago: int = 1
    error: str | None = None
    # How many to make, an hour apart (the first of them the oldest).
    repeat: int = 1


def ai_calls(session: Session, now: datetime, specs: Sequence[CallSpec]) -> int:
    """Records AI calls as of now, for the usage page to show, and returns how many."""
    made = 0
    for spec in specs:
        for place in range(spec.repeat):
            session.add(
                AiCall(
                    occurred_at=now - timedelta(hours=spec.hours_ago + spec.repeat - 1 - place),
                    purpose=spec.purpose,
                    about=spec.about,
                    provider=spec.provider,
                    model=spec.model,
                    level="balanced",
                    ok=spec.ok,
                    input_tokens=spec.input_tokens,
                    output_tokens=spec.output_tokens,
                    cached_tokens=spec.cached_tokens,
                    cost_micros=spec.cost_micros,
                    duration_ms=1800,
                    error=spec.error,
                    prompt="HOST_1 was scanned by WAN_1 on port 22.",
                    answer=None if spec.error else "HOST_1 was probed by WAN_1; nothing got in.",
                )
            )
            made += 1
    session.flush()
    return made


class FeedSpec(NamedTuple):
    """A feed for `feeds` to make, as discovery would have found it."""

    integration: str = "opnsense"
    native_name: str = ""
    connection: str | None = None
    label: str = ""
    detail: str = ""
    # The interface it is placed on, made if there isn't one with that name; none leaves the feed
    # not placed.
    interface: str | None = None
    role: str = "other"
    ignored: bool = False


def feeds(session: Session, specs: Sequence[FeedSpec]) -> int:
    """Makes feeds, and the interfaces they are placed on, the way the Interfaces page leaves
    them. Returns how many feeds were made."""
    for spec in specs:
        placed: Interface | None = None
        if spec.interface:
            placed = session.scalars(
                select(Interface).where(Interface.name == spec.interface)
            ).first()
            if placed is None:
                placed = Interface(
                    name=spec.interface,
                    role=spec.role,
                    position=len(session.scalars(select(Interface.id)).all()),
                )
                session.add(placed)
                session.flush()
        session.add(
            InterfaceFeed(
                integration=spec.integration,
                connection=spec.connection or _CONNECTIONS.get(spec.integration, "e2e"),
                native_name=spec.native_name,
                label=spec.label,
                detail=spec.detail,
                interface_id=placed.id if placed else None,
                ignored=spec.ignored,
            )
        )
    session.flush()
    return len(specs)


class Listed(NamedTuple):
    """One way a program listed a device, as `assets` makes it."""

    source: str = "opnsense"
    via: str = "arp"
    minutes_ago: float = 1
    # Whether the program listed it as one of its own addresses (the firewall's own interfaces).
    own: bool = False


class AssetSpec(NamedTuple):
    """A device for `assets` to make, as the programs listed it."""

    hostname: str | None = None
    # Made up, from the order it comes in, when left out.
    mac: str | None = None
    vendor: str | None = None
    # The addresses it has now; and the ones it had when it was first listed and has not had since.
    addresses: tuple[str, ...] = ()
    earlier: tuple[str, ...] = ()
    listed: tuple[Listed, ...] = (Listed(),)
    # How long ago it was first listed.
    first_seen_hours: float = 24 * 30


class HostSpec(NamedTuple):
    """A machine with no hardware address for `assets` to make, such as a Wazuh agent."""

    key: str
    hostname: str | None = None
    address: str | None = None
    state: str = "active"
    online: bool = True
    minutes_ago: float = 0
    source: str = "wazuh"
    connection: str = "manager"
    via: str = "agent"


class AssetsRecorded(NamedTuple):
    devices: int
    hosts: int


def _seen(
    spec: AssetSpec,
    mac: str,
    now: datetime,
    minutes_ago: float,
    addresses: Sequence[str],
    own: bool,
) -> list[NewSighting]:
    """A device listed at a moment, once for each address it has."""
    found = [
        NewSighting.of(
            mac,
            now - timedelta(minutes=minutes_ago),
            address=address,
            hostname=spec.hostname,
            vendor=spec.vendor,
            own=own,
        )
        for address in addresses or (None,)
    ]
    return [item for item in found if item is not None]


def assets(
    session: Session, now: datetime, devices: Sequence[AssetSpec], hosts: Sequence[HostSpec]
) -> AssetsRecorded:
    """Stores devices as the integrations that list them leave them: each listed by the ways it
    names at the times it names, with the addresses it has now, and the machines the Assets page
    merges into them or lists beside them."""
    for number, spec in enumerate(devices):
        mac = spec.mac or f"00:e2:00:00:{number // 256:02x}:{number % 256:02x}"
        # It is first listed the way it is listed first, long ago.
        way = spec.listed[0] if spec.listed else Listed()
        record_devices(
            session,
            _seen(
                spec,
                mac,
                now,
                spec.first_seen_hours * 60,
                (*spec.earlier, *spec.addresses),
                way.own,
            ),
            now,
            source=way.source,
            via=way.via,
        )
        for listed in spec.listed:
            record_devices(
                session,
                _seen(spec, mac, now, listed.minutes_ago, spec.addresses, listed.own),
                now,
                source=listed.source,
                via=listed.via,
            )
    for host in hosts:
        found = NewHost.of(
            host.key,
            now - timedelta(minutes=host.minutes_ago),
            state=host.state,
            online=host.online,
            address=host.address,
            hostname=host.hostname,
        )
        if found is not None:
            record_hosts(
                session,
                [found],
                now,
                source=host.source,
                connection=host.connection,
                via=host.via,
                complete=False,
            )
    session.flush()
    return AssetsRecorded(len(devices), len(hosts))


class BaselineSpec(NamedTuple):
    """What is learned of an interface's traffic: the same bytes (`megabytes`) in each hour of the
    day, in one direction, and how far each hour may stray (`spread` is a share of it)."""

    interface: str
    direction: Literal["received", "sent"] = "received"
    megabytes: float = 200
    spread: float = 0.1
    # Hours since an hour that was far above it, if there was one.
    unusual_hours_ago: int | None = None


class PlaceSpec(NamedTuple):
    """A place a device is known to talk to, learned `days` ago."""

    client: str
    network: str
    port: int = 443
    hits: int = 5
    days: int = 10
    expected: bool = False


def baselines(
    session: Session,
    settings: Settings,
    now: datetime,
    interfaces: Sequence[BaselineSpec],
    places: Sequence[PlaceSpec],
) -> int:
    """Stores what was learned of the traffic of interfaces and of where devices talk to, as the
    learning leaves it, without the weeks it takes. Returns how many rows it kept."""
    kept = 0
    for spec in interfaces:
        name = "interface.bytes_in" if spec.direction == "received" else "interface.bytes_out"
        labels = {"interface": spec.interface}
        found = NewSample(
            source="opnsense", connection="api", name=name, value=1, sampled_at=now, labels=labels
        )
        record_samples(session, settings, [found], now)
        series = session.scalars(
            select(MetricSeries).where(MetricSeries.fingerprint == found.fingerprint)
        ).one()
        for hour in range(24):
            session.merge(
                TrafficBaseline(
                    series_id=series.id,
                    bucket=traffic_baselines.ANY_DAY + hour,
                    samples=traffic_baselines.MIN_HOURS * 4,
                    median=spec.megabytes * 1024**2,
                    spread=spec.megabytes * 1024**2 * spec.spread,
                    updated_at=now,
                )
            )
            kept += 1
        if spec.unusual_hours_ago is not None:
            at = now - timedelta(hours=spec.unusual_hours_ago)
            record_events(
                session,
                settings,
                [
                    NewEvent(
                        source=baselines_module.SOURCE,
                        connection=baselines_module.CONNECTION,
                        kind=baselines_module.KIND,
                        severity=Severity.LOW,
                        occurred_at=at,
                        identity=("traffic", spec.interface, spec.direction, at.isoformat()),
                        summary=f"{spec.interface} {spec.direction} far more than is usual.",
                        signature="Traffic far above what is usual",
                        iface=spec.interface,
                        raw={
                            "baseline": "traffic",
                            "direction": spec.direction,
                            "observed_bytes": spec.megabytes * 1024**2 * 5,
                            "usual_bytes": spec.megabytes * 1024**2,
                        },
                    )
                ],
                now,
            )
            kept += 1
    for place in places:
        session.merge(
            KnownDestination(
                client=ip_address(place.client),
                network=ip_network(place.network),
                port=place.port,
                first_seen_at=now - timedelta(days=place.days),
                last_seen_at=now - timedelta(hours=1),
                hits=place.hits,
                expected=place.expected,
            )
        )
        kept += 1
    session.flush()
    return kept


class TrafficSpec(NamedTuple):
    """What ntopng measured of one host: the bytes it sent and received, each hour, oldest first,
    the last of them the hour we are in."""

    host: str
    sent: Sequence[float] = ()
    received: Sequence[float] = ()


def traffic(
    session: Session, settings: Settings, now: datetime, specs: Sequence[TrafficSpec]
) -> int:
    """Stores what ntopng read of the hosts, an hour apart, and returns how many were new. Its
    counters only rise, so a reading that falls is one that started again."""
    base = now.replace(minute=0, second=0, microsecond=0)
    samples = [
        NewSample(
            source="ntopng",
            connection="api",
            name=name,
            value=value,
            sampled_at=base - timedelta(hours=back),
            labels={"host": spec.host},
        )
        for spec in specs
        for name, readings in (
            ("host.bytes_sent", spec.sent),
            ("host.bytes_received", spec.received),
        )
        for back, value in zip(range(len(readings) - 1, -1, -1), readings, strict=True)
    ]
    return record_samples(session, settings, samples, now)
