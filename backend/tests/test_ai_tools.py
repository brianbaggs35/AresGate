"""What the assistant may look at: each lookup finds what it says, reads only, and writes what it
finds through the redactor, so a provider that must not see an address sees a stand-in."""

from dataclasses import replace
from datetime import timedelta
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.ai import denials, tools
from app.ai.redaction import Level, Redactor
from app.ai.tools import Args, Ref
from app.assets import profile
from app.baselines import traffic as traffic_baselines
from app.config import Settings
from app.events.event import NewEvent, Severity
from app.events.store import record as record_events
from app.incidents import names
from app.intel import greynoise, otx, overrides, subjects, virustotal
from app.intel import store as intel_store
from app.intel.virustotal import Report
from app.models import (
    Agent,
    AgentRun,
    CollectorHealth,
    Device,
    DeviceAddress,
    Incident,
    IncidentChain,
    IntegrationConnection,
    KnownDestination,
    TrafficBaseline,
    VerdictRule,
)
from app.models.base import utcnow
from tests.helpers import new_event
from tests.test_ai_service import NOW
from tests.test_ai_triage import ATTACKER, DEVICE, incident, kept, signals
from tests.test_baselines_report import deviate
from tests.test_baselines_traffic import feed
from tests.test_probes_learning import source

HOUR = timedelta(hours=1)
PUBLIC = ip_address("93.184.216.34")
HOME = ip_address(DEVICE)


def save_report(session: Session, address: IPv4Address | IPv6Address, report: Report) -> None:
    """Keeps what VirusTotal reported of an address, as the address's answer."""
    intel_store.keep(
        session,
        virustotal.PROVIDER,
        subjects.of_address(address),
        virustotal.Reported(report),
        report.analysed_at,
    )


def save_noise(
    session: Session,
    address: IPv4Address | IPv6Address,
    *,
    malicious: int = 0,
    details: tuple[tuple[str, str], ...] = (),
) -> None:
    """Keeps what GreyNoise reported of an address, as the address's answer."""
    intel_store.keep(
        session,
        greynoise.PROVIDER,
        subjects.of_address(address),
        greynoise.Reported(
            greynoise.Report(
                malicious=malicious,
                suspicious=0,
                harmless=0,
                undetected=0,
                reputation=0,
                analysed_at=NOW,
                details=details,
            )
        ),
        NOW,
    )


def save_pulses(
    session: Session, address: IPv4Address | IPv6Address, *, malicious: int, suspicious: int
) -> None:
    """Keeps what AlienVault OTX reported of an address, as the address's answer."""
    intel_store.keep(
        session,
        otx.PROVIDER,
        subjects.of_address(address),
        otx.Reported(
            otx.Report(
                malicious=malicious,
                suspicious=suspicious,
                harmless=0,
                undetected=0,
                reputation=0,
                analysed_at=NOW,
            )
        ),
        NOW,
    )


REPORT = Report(
    malicious=3,
    suspicious=1,
    harmless=60,
    undetected=20,
    reputation=-12,
    analysed_at=NOW - timedelta(days=2),
    country="NL",
    owner="Example Hosting",
    asn=64500,
)


def redactor(session: Session, level: Level = Level.LOCAL) -> Redactor:
    return Redactor(session, level, NOW)


def run(
    session: Session,
    name: str,
    args: Args | None = None,
    level: Level = Level.LOCAL,
    shown: Redactor | None = None,
) -> tools.Found:
    tool = tools.by_name(name)
    assert tool is not None
    return tool.run(session, shown or redactor(session, level), args or Args(), NOW)


class TestTheList:
    def test_every_tool_is_found_by_its_name_and_nothing_else_is(self) -> None:
        assert tools.names() == (
            "open_incidents",
            "unclassified_incidents",
            "incident",
            "alerts",
            "blocked_sources",
            "device",
            "baseline_for_interface",
            "usual_destinations_for_device",
            "open_ports",
            "installed_software",
            "host_vulnerabilities",
            "host_details",
            "integrations",
            "reputation",
            "vulnerability",
            "scanners",
            "who_is",
            "trusted",
            "attack_chains",
            "new_devices",
            "noisy_alerts",
            "targeted_ports",
            "what_changed",
            "repeated_incidents",
            "agent_findings",
            "cleanup_candidates",
        )
        assert all(tools.by_name(name) is not None for name in tools.names())
        assert tools.by_name("delete_everything") is None

    def test_every_tool_says_what_it_gives(self) -> None:
        assert all(tool.description.endswith(".") for tool in tools.TOOLS)


class TestOpenIncidents:
    def test_the_most_serious_come_first_with_what_the_ai_made_of_them(
        self, session: Session
    ) -> None:
        low = incident(session, subject="198.51.100.9", severity=1, confidence=90)
        high = incident(session, severity=3, confidence=60, title="Guessing at ssh")
        kept(session, high, headline="Someone guessed passwords")
        session.commit()

        found = run(session, "open_incidents")

        assert [line.split("]")[0] for line in found.lines] == [
            f"[incident {high.id}",
            f"[incident {low.id}",
        ]
        assert "high, AresGate's confidence 60 of 100, open: Guessing at ssh" in found.lines[0]
        assert "the AI's reading: probe, Someone guessed passwords" in found.lines[0]
        assert "the AI's reading" not in found.lines[1]
        assert [(ref.kind, ref.key) for ref in found.refs] == [
            ("incident", str(high.id)),
            ("incident", str(low.id)),
        ]
        assert found.summary == "2 open incidents"

    def test_settled_incidents_and_the_ones_the_owner_quieted_are_left_out(
        self, session: Session
    ) -> None:
        incident(session, status="resolved")
        incident(session, subject="198.51.100.9", verdict="not_suspicious")
        mine = incident(session, subject="198.51.100.10", verdict="threat", status="investigating")
        session.commit()

        found = run(session, "open_incidents")

        assert [ref.key for ref in found.refs] == [str(mine.id)]
        assert found.summary == "1 open incident"

    def test_how_many_is_kept_within_the_limits(self, session: Session) -> None:
        for number in range(12):
            incident(session, subject=f"198.51.100.{number}")
        session.commit()

        assert len(run(session, "open_incidents", Args(limit=500)).lines) == tools.MAX_ITEMS
        assert len(run(session, "open_incidents", Args(limit=-3)).lines) == 1
        assert len(run(session, "open_incidents").lines) == 5

    def test_with_none_it_says_so(self, session: Session) -> None:
        found = run(session, "open_incidents")

        assert found.lines == ["There are no open incidents."]
        assert (found.refs, found.summary) == ([], "no open incidents")

    def test_a_provider_that_may_not_see_addresses_is_not_shown_them(
        self, session: Session
    ) -> None:
        incident(session)
        session.commit()

        found = run(session, "open_incidents", level=Level.STRICT)

        assert ATTACKER not in " ".join(found.lines)
        assert "EXT_" in " ".join(found.lines)


class TestIncident:
    def test_it_gives_everything_known_about_one(self, session: Session) -> None:
        found = incident(session)
        signals(session, found)
        session.commit()

        result = run(session, "incident", Args(id=found.id))

        assert result.lines[0] == f"[incident {found.id}]"
        assert any("ET SCAN 0" in line for line in result.lines)
        assert [(ref.kind, ref.key, ref.label) for ref in result.refs] == [
            ("incident", str(found.id), f"Incident {found.id}")
        ]
        assert result.summary == f"incident {found.id}"

    def test_one_that_is_not_there_is_said_not_to_be(self, session: Session) -> None:
        for args in (Args(id=4040), Args()):
            result = run(session, "incident", args)

            assert result.refs == []
            assert result.summary == "no such incident"
            assert result.lines == [f"There is no incident {args.id}."]


class TestAlerts:
    def test_they_are_the_latest_first_with_who_to_whom(
        self, session: Session, settings: Settings
    ) -> None:
        record_events(
            session,
            settings,
            [
                new_event(
                    severity=Severity.HIGH,
                    occurred_at=NOW - HOUR,
                    identity=("a",),
                    signature="ET EXPLOIT attempt",
                    src_address=ATTACKER,
                    src_port=4444,
                    dst_address=DEVICE,
                    dst_port=22,
                ),
                new_event(occurred_at=NOW - 2 * HOUR, identity=("b",), summary="Login failed"),
            ],
            NOW,
        )
        session.commit()

        found = run(session, "alerts")

        assert len(found.lines) == 2
        assert found.lines[0].endswith(f"ET EXPLOIT attempt {ATTACKER}:4444 -> {DEVICE}:22")
        assert " wazuh high: " in found.lines[0]
        assert found.lines[1].endswith("Login failed ? -> ?")
        assert found.summary == "2 alerts in 24 hours"

    def test_only_the_hours_asked_for_count(self, session: Session, settings: Settings) -> None:
        record_events(
            session, settings, [new_event(occurred_at=NOW - 3 * HOUR, identity=("a",))], NOW
        )
        session.commit()

        assert run(session, "alerts", Args(hours=2)).summary == "no alerts in 2 hours"
        assert run(session, "alerts", Args(hours=0)).summary == "no alerts in 1 hour"
        assert run(session, "alerts", Args(hours=9999)).summary == "1 alert in 168 hours"
        assert run(session, "alerts", Args(hours=4)).summary == "1 alert in 4 hours"

    def test_with_none_it_says_so(self, session: Session) -> None:
        found = run(session, "alerts")

        assert found.lines == ["There were no alerts in the last 24 hours."]

    def test_addresses_are_stand_ins_for_a_provider_that_may_not_see_them(
        self, session: Session, settings: Settings
    ) -> None:
        record_events(
            session,
            settings,
            [new_event(occurred_at=NOW - HOUR, identity=("a",), src_address=ATTACKER)],
            NOW,
        )
        session.commit()

        found = run(session, "alerts", level=Level.STRICT)

        assert ATTACKER not in found.lines[0]
        assert "EXT_" in found.lines[0]


class TestBlockedSources:
    def test_the_address_blocked_most_comes_first(
        self, session: Session, settings: Settings
    ) -> None:
        record_events(
            session,
            settings,
            [
                new_event(
                    source="opnsense",
                    kind="firewall",
                    severity=Severity.LOW,
                    src_address=address,
                    occurred_at=NOW - HOUR,
                    identity=(f"{address}-{number}",),
                )
                for address, count in ((ATTACKER, 3), ("198.51.100.9", 1))
                for number in range(count)
            ],
            NOW,
        )
        session.commit()

        found = run(session, "blocked_sources", Args(limit=1))

        assert found.lines == [f"{ATTACKER}: 3 connections blocked"]
        assert found.summary == "1 blocked address"
        assert run(session, "blocked_sources").summary == "2 blocked addresses"

    def test_with_none_it_says_so(self, session: Session) -> None:
        found = run(session, "blocked_sources", Args(hours=6))

        assert found.lines == ["The firewall blocked nothing in the last 6 hours."]
        assert found.summary == "nothing blocked in 6 hours"


class TestDevice:
    def devices(self, session: Session) -> tuple[Device, Device]:
        """A NAS and a printer, in that order."""
        nas = Device(
            mac="aa:bb:cc:00:00:01",
            hostname="nas",
            vendor="Synology",
            first_seen_at=NOW - 30 * HOUR,
            last_seen_at=NOW - HOUR,
        )
        printer = Device(
            mac="aa:bb:cc:00:00:02",
            hostname=None,
            vendor="Brother",
            first_seen_at=NOW - 40 * HOUR,
            last_seen_at=NOW - 2 * HOUR,
        )
        session.add_all([nas, printer])
        session.flush()
        session.add_all(
            [
                DeviceAddress(
                    device_id=nas.id,
                    address=ip_address(DEVICE),
                    first_seen_at=NOW - HOUR,
                    last_seen_at=NOW - HOUR,
                ),
                DeviceAddress(
                    device_id=printer.id,
                    address=ip_address("192.168.1.30"),
                    first_seen_at=NOW - HOUR,
                    last_seen_at=NOW - HOUR,
                ),
            ]
        )
        session.commit()
        return nas, printer

    def test_it_is_found_by_part_of_a_name_or_a_maker(self, session: Session) -> None:
        nas, _ = self.devices(session)

        by_name = run(session, "device", Args(name="NA"))
        by_maker = run(session, "device", Args(name="brother"))

        assert by_name.lines == [
            f"[device {nas.id}] nas, made by Synology; addresses: {DEVICE}; first seen "
            f"{NOW - 30 * HOUR:%Y-%m-%d %H:%M} UTC, last seen {NOW - HOUR:%Y-%m-%d %H:%M} UTC"
        ]
        assert by_name.summary == "1 device"
        assert by_maker.lines[0].endswith(
            "unnamed, made by Brother; addresses: 192.168.1.30; first seen "
            f"{NOW - 40 * HOUR:%Y-%m-%d %H:%M} UTC, last seen {NOW - 2 * HOUR:%Y-%m-%d %H:%M} UTC"
        )

    def test_what_it_found_can_be_cited_by_the_device_it_is_about(self, session: Session) -> None:
        nas, printer = self.devices(session)

        found = run(session, "device", Args(name="NA"))
        unnamed = run(session, "device", Args(name="brother"))

        assert found.refs == [Ref("device", str(nas.id), "nas")]
        assert unnamed.refs == [Ref("device", str(printer.id), f"Device {printer.id}")]
        assert found.lines[0].startswith(f"[device {nas.id}] ")

    def test_a_device_is_found_by_its_number_too(self, session: Session) -> None:
        nas, printer = self.devices(session)

        found = run(session, "device", Args(id=printer.id))

        assert found.refs == [Ref("device", str(printer.id), f"Device {printer.id}")]
        assert nas.id != printer.id
        assert run(session, "device", Args(id=999_999)).lines == [
            "No device on the home network matches that."
        ]

    def test_what_the_owner_said_it_is_goes_with_it(self, session: Session) -> None:
        self.devices(session)
        nas = session.scalars(select(Device).where(Device.hostname == "nas")).one()
        profile.save(session, f"device-{nas.id}", "nas", "Holds the family photos", NOW)
        session.commit()

        found = run(session, "device", Args(name="NA"))

        assert (
            ", made by Synology, which the owner says is a storage (nas) (Holds the family"
            in (found.lines[0])
        )

    def test_it_is_found_by_an_address_or_a_hardware_address(self, session: Session) -> None:
        self.devices(session)

        assert " nas, " in run(session, "device", Args(name=DEVICE)).lines[0]
        assert " unnamed, " in run(session, "device", Args(name="AA-BB-CC-00-00-02")).lines[0]

    def test_a_percent_sign_is_not_a_wildcard(self, session: Session) -> None:
        self.devices(session)

        assert run(session, "device", Args(name="%")).summary == "no such device"

    def test_the_stand_in_a_provider_was_shown_means_the_device_it_stood_for(
        self, session: Session
    ) -> None:
        self.devices(session)
        shown = redactor(session, Level.BALANCED)
        stand_in = shown.address(DEVICE)

        found = run(session, "device", Args(name=stand_in), shown=shown)

        assert found.summary == "1 device"
        assert DEVICE not in found.lines[0]
        assert stand_in in found.lines[0]

    def test_no_name_or_no_match_is_said(self, session: Session) -> None:
        self.devices(session)

        assert run(session, "device").summary == "no device named"
        assert run(session, "device", Args(name="   ")).summary == "no device named"
        assert run(session, "device", Args(name="fridge")).lines == [
            "No device on the home network matches that."
        ]

    def test_a_device_with_no_address_known_says_so(self, session: Session) -> None:
        session.add(
            Device(
                mac="aa:bb:cc:00:00:09",
                hostname="lamp",
                first_seen_at=NOW,
                last_seen_at=NOW,
            )
        )
        session.commit()

        line = run(session, "device", Args(name="lamp")).lines[0]

        assert "addresses: none known" in line
        assert "made by" not in line


class TestIntegrations:
    def test_each_is_listed_with_how_it_is_doing_and_the_collectors_that_fail(
        self, session: Session
    ) -> None:
        session.add_all(
            [
                IntegrationConnection(
                    integration="opnsense",
                    connection="api",
                    base_url="https://fw.test",
                    last_success_at=NOW - HOUR,
                ),
                IntegrationConnection(
                    integration="ntopng",
                    connection="api",
                    base_url="https://top.test",
                    last_error=f"Could not reach {ATTACKER}",
                ),
                IntegrationConnection(
                    integration="mystery", connection="api", base_url="https://x.test"
                ),
            ]
        )
        session.add_all(
            [
                CollectorHealth(
                    collector="alerts",
                    integration="ntopng",
                    connection="api",
                    interval_seconds=60,
                    consecutive_failures=4,
                    last_error="The key was refused",
                    updated_at=NOW,
                ),
                CollectorHealth(
                    collector="hosts",
                    integration="ntopng",
                    connection="api",
                    interval_seconds=60,
                    consecutive_failures=0,
                    updated_at=NOW,
                ),
                CollectorHealth(
                    collector="logs",
                    integration="opnsense",
                    connection="api",
                    interval_seconds=60,
                    consecutive_failures=1,
                    updated_at=NOW,
                ),
            ]
        )
        session.commit()

        found = run(session, "integrations", level=Level.STRICT)

        text = "\n".join(found.lines)
        assert "[integration mystery] mystery (api): last worked never" in text
        assert f"last worked {NOW - HOUR:%Y-%m-%d %H:%M} UTC" in text
        assert "failing: Could not reach EXT_" in text
        assert ATTACKER not in text
        assert "collector alerts of ntopng: failed 4 times in a row: The key was refused" in text
        assert "collector logs of opnsense: failed 1 times in a row: no reason given" in text
        assert "hosts" not in text
        assert [(ref.kind, ref.key) for ref in found.refs] == [
            ("integration", "mystery"),
            ("integration", "ntopng"),
            ("integration", "opnsense"),
        ]
        assert found.summary == "3 integrations, 2 collectors failing"

    def test_with_none_connected_it_says_so(self, session: Session) -> None:
        found = run(session, "integrations")

        assert found.lines == ["No integration is connected yet."]
        assert found.summary == "no integrations"


def test_nothing_in_the_list_writes() -> None:
    # A lookup is given the session to read with. This is the cheap guard that a tool added
    # later doesn't quietly change something: none of these functions may add, delete or commit.
    import inspect

    for tool in tools.TOOLS:
        source = inspect.getsource(tool.run)
        assert not any(
            word in source for word in (".add(", ".delete(", ".commit(", ".flush(", "insert(")
        ), tool.name


class TestReputation:
    """What VirusTotal has said of one address on the internet, read by the assistant."""

    def test_an_address_on_the_internet_is_described_by_the_engines_and_its_owner(
        self, session: Session
    ) -> None:
        save_report(session, PUBLIC, REPORT)
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert found.lines == [
            f"{PUBLIC}: 3 of 84 engines flag it as malicious, 1 as suspicious, 60 as harmless "
            "and 20 found nothing.",
            "Owner Example Hosting, country NL, community score -12, "
            f"analysed {REPORT.analysed_at:%Y-%m-%d %H:%M} UTC.",
        ]
        assert found.summary == f"VirusTotal's report on {PUBLIC}"

    def test_what_the_owner_ruled_of_an_address_comes_first_and_stands_over_the_report(
        self, session: Session
    ) -> None:
        save_report(session, PUBLIC, REPORT)
        overrides.rule(session, subjects.of_address(PUBLIC), "safe", "A friend's server", utcnow())
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert found.lines[0] == (
            f"The owner of the network has ruled {PUBLIC} safe: A friend's server "
            "That stands over what VirusTotal says."
        )
        assert f"{PUBLIC}: 3 of 84 engines flag it as malicious" in found.lines[1]

    def test_an_address_with_a_ruling_and_no_report_says_both(self, session: Session) -> None:
        overrides.rule(session, subjects.of_address(PUBLIC), "suspicious", None, utcnow())
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert found.lines == [
            f"The owner of the network has ruled {PUBLIC} suspicious. "
            "That stands over what VirusTotal says.",
            f"VirusTotal hasn't reported on {PUBLIC}: it hasn't been asked, or it has no report.",
        ]

    def test_a_report_without_an_owner_or_country_says_so(self, session: Session) -> None:
        save_report(session, PUBLIC, replace(REPORT, owner=None, country=None))
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert "Owner unknown owner, country unknown, community score -12" in found.lines[1]

    def test_an_address_nobody_has_reported_on_says_so(self, session: Session) -> None:
        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert found.lines == [
            f"VirusTotal hasn't reported on {PUBLIC}: it hasn't been asked, or it has no report."
        ]
        assert found.summary == f"no VirusTotal report on {PUBLIC}"

    def test_what_otx_says_comes_before_what_virustotal_says(self, session: Session) -> None:
        save_pulses(session, PUBLIC, malicious=2, suspicious=1)
        save_report(session, PUBLIC, REPORT)
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert found.lines[0] == (
            f"AlienVault OTX: {PUBLIC} is named by 3 pulses, 2 of them naming malware, an "
            "adversary or an attack technique; OTX makes it malicious."
        )
        assert f"{PUBLIC}: 3 of 84 engines flag it as malicious" in found.lines[1]
        assert found.summary == f"VirusTotal's report on {PUBLIC}"

    def test_an_address_otx_alone_has_reported_on_says_what_otx_found_and_that_virustotal_has_not(
        self, session: Session
    ) -> None:
        save_pulses(session, PUBLIC, malicious=0, suspicious=0)
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert found.lines == [
            f"AlienVault OTX: no pulse names {PUBLIC}, which says little about it.",
            f"VirusTotal hasn't reported on {PUBLIC}: it hasn't been asked, or it has no report.",
        ]
        assert found.summary == f"AlienVault OTX's report on {PUBLIC}, none from VirusTotal"

    def test_what_greynoise_says_is_told_and_counts_as_a_report_when_virustotal_has_none(
        self, session: Session
    ) -> None:
        save_noise(
            session,
            PUBLIC,
            malicious=1,
            details=((greynoise.CLASSIFICATION, "malicious"), (greynoise.TAGS, "Mirai")),
        )
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert found.lines == [
            f"GreyNoise: {PUBLIC} is seen scanning the internet and classified malicious; "
            "tags Mirai; GreyNoise makes it malicious.",
            f"VirusTotal hasn't reported on {PUBLIC}: it hasn't been asked, or it has no report.",
        ]
        assert found.summary == f"GreyNoise's report on {PUBLIC}, none from VirusTotal"

    def test_the_services_that_have_reported_are_all_named_when_virustotal_has_not(
        self, session: Session
    ) -> None:
        save_pulses(session, PUBLIC, malicious=0, suspicious=0)
        save_noise(session, PUBLIC, malicious=1)
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)))

        assert found.summary == (
            f"AlienVault OTX's report and GreyNoise's report on {PUBLIC}, none from VirusTotal"
        )

    def test_an_address_on_the_home_network_is_not_looked_for(self, session: Session) -> None:
        found = run(session, "reputation", Args(name=str(HOME)))

        assert found.lines == [f"{HOME} isn't on the internet, so VirusTotal isn't asked about it."]
        assert found.summary == f"{HOME} isn't on the internet"

    @pytest.mark.parametrize("name", [None, "", "the nas", "10.0.0.999"])
    def test_something_that_is_not_an_address_is_refused(
        self, session: Session, name: str | None
    ) -> None:
        found = run(session, "reputation", Args(name=name))

        assert found.lines == ["Give the address to look up, such as 203.0.113.7."]
        assert found.summary == "no address given"

    def test_at_the_strictest_level_the_address_is_a_stand_in(self, session: Session) -> None:
        save_report(session, PUBLIC, REPORT)
        session.commit()

        found = run(session, "reputation", Args(name=str(PUBLIC)), level=Level.STRICT)

        text = "\n".join(found.lines)
        assert str(PUBLIC) not in text
        assert "EXT_" in text


class TestNewDevices:
    def seen(self, session: Session, mac: str, first: object, **changes: object) -> Device:
        fields: dict[str, object] = {
            "mac": mac,
            "hostname": None,
            "first_seen_at": first,
            "last_seen_at": NOW,
            **changes,
        }
        found = Device(**fields)
        session.add(found)
        session.flush()
        return found

    def test_devices_first_seen_within_the_hours_are_listed_newest_first(
        self, session: Session
    ) -> None:
        old = self.seen(session, "aa:bb:cc:00:00:01", NOW - 30 * HOUR, hostname="nas")
        fresh = self.seen(
            session, "aa:bb:cc:00:00:02", NOW - 2 * HOUR, hostname="camera", vendor="Acme"
        )
        bare = self.seen(session, "aa:bb:cc:00:00:03", NOW - HOUR)
        session.add(
            DeviceAddress(
                device_id=fresh.id, address=HOME, first_seen_at=NOW - HOUR, last_seen_at=NOW
            )
        )
        assert old.id
        assert bare.id
        session.commit()

        found = run(session, "new_devices")

        assert found.summary == "2 new devices"
        assert found.lines == [
            f"[device {bare.id}] unnamed; addresses: none known; first seen "
            f"{NOW - HOUR:%Y-%m-%d %H:%M} UTC",
            f"[device {fresh.id}] camera, made by Acme; addresses: {HOME}; first seen "
            f"{NOW - 2 * HOUR:%Y-%m-%d %H:%M} UTC",
        ]
        assert found.refs == [
            Ref("device", str(bare.id), f"Device {bare.id}"),
            Ref("device", str(fresh.id), "camera"),
        ]
        assert run(session, "new_devices", Args(hours=48, limit=1)).summary == "1 new device"

    def test_with_none_it_says_so(self, session: Session) -> None:
        found = run(session, "new_devices", Args(hours=6))

        assert found.lines == ["No new device appeared in the last 6 hours."]
        assert found.summary == "no new devices in 6 hours"

    def test_a_provider_that_may_not_see_addresses_is_shown_stand_ins(
        self, session: Session
    ) -> None:
        fresh = self.seen(session, "aa:bb:cc:00:00:02", NOW - HOUR, hostname="camera")
        session.add(
            DeviceAddress(
                device_id=fresh.id, address=HOME, first_seen_at=NOW - HOUR, last_seen_at=NOW
            )
        )
        session.commit()

        [line] = run(session, "new_devices", level=Level.STRICT).lines

        assert str(HOME) not in line
        assert "camera" not in line


class TestNoisyAlerts:
    def test_the_alert_reported_most_comes_first_with_how_widely_it_spread(
        self, session: Session, settings: Settings
    ) -> None:
        record_events(
            session,
            settings,
            [
                new_event(
                    severity=Severity.HIGH,
                    occurred_at=NOW - HOUR,
                    identity=(f"a{number}",),
                    signature="ET SCAN ssh",
                    src_address=f"198.51.100.{number}",
                    dst_address=DEVICE,
                )
                for number in range(1, 4)
            ]
            + [new_event(occurred_at=NOW - HOUR, identity=("b",), signature=None)],
            NOW,
        )
        session.commit()

        found = run(session, "noisy_alerts")

        assert found.summary == "2 repeated alerts"
        assert found.lines[0] == "wazuh high: ET SCAN ssh, 3 times from 3 addresses to 1 address"
        assert found.lines[1].startswith("wazuh medium: an alert with no name, 1 time from")

    def test_with_none_it_says_so(self, session: Session) -> None:
        found = run(session, "noisy_alerts", Args(hours=3))

        assert found.lines == ["There were no alerts in the last 3 hours."]
        assert found.summary == "no alerts in 3 hours"


class TestTargetedPorts:
    def test_the_port_refused_most_comes_first_with_how_many_addresses_tried_it(
        self, session: Session, settings: Settings
    ) -> None:
        def blocked(number: int, port: int | None, protocol: str | None, who: str) -> NewEvent:
            return new_event(
                source="opnsense",
                kind="firewall",
                severity=Severity.LOW,
                src_address=who,
                dst_port=port,
                protocol=protocol,
                occurred_at=NOW - HOUR,
                identity=(f"f{number}",),
            )

        record_events(
            session,
            settings,
            [
                blocked(1, 22, "tcp", "198.51.100.1"),
                blocked(2, 22, "tcp", "198.51.100.2"),
                blocked(3, 22, "tcp", "198.51.100.2"),
                blocked(4, 3389, None, "198.51.100.3"),
                blocked(5, None, "udp", "198.51.100.4"),
            ],
            NOW,
        )
        session.commit()

        found = run(session, "targeted_ports")

        assert found.lines == [
            "port 22/tcp: 3 connections refused from 2 addresses",
            "port 3389/any: 1 connection refused from 1 address",
        ]
        assert found.summary == "2 targeted ports"

    def test_with_none_it_says_so(self, session: Session) -> None:
        found = run(session, "targeted_ports", Args(hours=2))

        assert found.lines == ["The firewall refused nothing aimed at a port in the last 2 hours."]
        assert found.summary == "no ports targeted in 2 hours"


class TestWhatChanged:
    def refused(
        self, session: Session, settings: Settings, port: int, when: list[tuple[int, str]]
    ) -> None:
        """Firewall refusals of a port, each as a number of hours ago and who tried."""
        record_events(
            session,
            settings,
            [
                new_event(
                    source="opnsense",
                    kind="firewall",
                    severity=Severity.LOW,
                    src_address=who,
                    dst_port=port,
                    protocol="tcp",
                    occurred_at=NOW - timedelta(hours=ago, minutes=at),
                    identity=(f"c{port}-{at}-{ago}-{who}",),
                )
                for at, (ago, who) in enumerate(when)
            ],
            NOW,
        )

    def usually(self, session: Session, settings: Settings, port: int, each_day: int) -> None:
        """A port refused this many times a day for the week before."""
        for day in range(1, 8):
            self.refused(session, settings, port, [(24 * day + 5, "192.0.2.7")] * each_day)

    def test_a_port_that_jumped_and_one_never_seen_before_are_named_and_the_quiet_are_not(
        self, session: Session, settings: Settings
    ) -> None:
        # Port 22: 2 a week ago, 12 now. Port 5555: 10 now, never before. Port 80: as always.
        # Port 23: 3 now, never before, which is too few to be a change.
        self.refused(session, settings, 22, [(48, "198.51.100.1"), (72, "198.51.100.1")])
        self.refused(session, settings, 22, [(1, f"198.51.100.{n}") for n in range(2, 14)])
        self.refused(session, settings, 5555, [(1, "198.51.100.50")] * 10)
        self.refused(session, settings, 23, [(1, "198.51.100.60")] * 3)
        self.usually(session, settings, 80, 10)
        self.refused(session, settings, 80, [(1, "192.0.2.7")] * 10)
        session.commit()

        found = run(session, "what_changed")

        assert found.lines[0].startswith("In the last 24 hours the firewall refused 35 connections")
        assert (
            found.lines[1] == "port 22/tcp: 12 connections, 42 times what is usual (fewer than 1)"
        )
        assert found.lines[2] == "port 5555/tcp: 10 connections, never refused before"
        assert found.lines[-1] == (
            "14 addresses refused in this window had never been refused in the 7 days before."
        )
        assert not any("port 23" in line or "port 80" in line for line in found.lines)
        assert found.summary == "how the last 24 hours compare with usual"

    def test_with_nothing_unusual_it_says_so(self, session: Session, settings: Settings) -> None:
        self.usually(session, settings, 80, 10)
        self.refused(session, settings, 80, [(2, "192.0.2.7")] * 10)
        session.commit()

        found = run(session, "what_changed", Args(hours=24, limit=2))

        assert "No port was aimed at much more than usual." in found.lines
        assert found.lines[-1].startswith("0 addresses refused")

    def test_with_nothing_refused_at_all_it_says_so(self, session: Session) -> None:
        found = run(session, "what_changed", Args(hours=6))

        assert found.lines == ["The firewall refused nothing in the last 6 hours, or before."]
        assert found.summary == "nothing refused, nothing usual"


class TestRepeatedIncidents:
    def test_open_incidents_that_say_the_same_thing_are_grouped(self, session: Session) -> None:
        first = incident(session, subject="198.51.100.1", title="Scanning ssh")
        second = incident(session, subject="198.51.100.2", title="Scanning ssh", severity=3)
        incident(session, subject="198.51.100.3", title="Something else")
        incident(session, subject="198.51.100.4", title="Scanning ssh", status="resolved")
        session.commit()

        found = run(session, "repeated_incidents")

        assert found.lines == [
            f'2 open incidents say "Scanning ssh" (up to high): '
            f"[incident {first.id}], [incident {second.id}]"
        ]
        assert [ref.key for ref in found.refs] == [str(first.id), str(second.id)]
        assert found.summary == "1 repeated incident"

    def test_with_none_it_says_so(self, session: Session) -> None:
        incident(session, title="Only one")
        session.commit()

        found = run(session, "repeated_incidents")

        assert found.lines == ["No open incidents repeat each other."]
        assert found.summary == "no repeated incidents"


class TestAgentFindings:
    def test_each_agent_is_listed_by_what_its_last_finished_run_reported(
        self, session: Session
    ) -> None:
        hunter = Agent(name="Night watch", template="threat_hunter")
        scanner = Agent(name="Scanner", template="exposure_scanner")
        session.add_all([hunter, scanner])
        session.flush()
        session.add_all(
            [
                AgentRun(
                    agent_id=hunter.id,
                    trigger="manual",
                    status="succeeded",
                    finished_at=NOW - timedelta(days=1),
                    summary="Old news.",
                    findings=[{"severity": "low", "title": "Settled"}],
                ),
                AgentRun(
                    agent_id=hunter.id,
                    trigger="manual",
                    status="succeeded",
                    finished_at=NOW - timedelta(hours=2),
                    summary="Something is going on.",
                    findings=[{"severity": "high", "title": "Brute force on the NAS"}],
                ),
                AgentRun(
                    agent_id=hunter.id,
                    trigger="manual",
                    status="failed",
                    finished_at=NOW,
                    summary="Broke.",
                ),
                AgentRun(
                    agent_id=scanner.id,
                    trigger="manual",
                    status="succeeded",
                    finished_at=NOW - timedelta(hours=1),
                    summary="",
                ),
            ]
        )
        session.commit()

        found = run(session, "agent_findings")

        assert found.lines == [
            f"Scanner, {NOW - timedelta(hours=1):%Y-%m-%d %H:%M} UTC: nothing",
            f"Night watch, {NOW - timedelta(hours=2):%Y-%m-%d %H:%M} UTC: Something is going on.",
            "- high: Brute force on the NAS",
        ]
        assert found.summary == "2 agent reports"

    def test_with_no_finished_run_it_says_so(self, session: Session) -> None:
        found = run(session, "agent_findings", Args(limit=2))

        assert found.lines == ["No agent has finished a run yet."]
        assert found.summary == "no agent findings"


class TestCleanupCandidates:
    def test_what_could_be_tidied_is_listed_with_a_key_to_name_it_by(
        self, session: Session
    ) -> None:
        first = incident(session, subject="198.51.100.1", title="Scanning ssh")
        second = incident(session, subject="198.51.100.2", title="Scanning ssh")
        session.commit()

        found = run(session, "cleanup_candidates")

        [line] = found.lines
        assert line.startswith("[candidate duplicates-")
        assert f"would dismiss [incident {second.id}]; [incident {first.id}] stays open" in line
        assert "85 of 100 sure" in line
        assert {ref.key for ref in found.refs} == {str(first.id), str(second.id)}
        assert found.summary == "1 thing to tidy"

    def test_with_nothing_to_tidy_it_says_so(self, session: Session) -> None:
        found = run(session, "cleanup_candidates", Args(limit=3))

        assert found.lines == ["There is nothing to tidy."]
        assert found.summary == "nothing to tidy"

    def test_a_stale_group_has_no_incident_that_stays(self, session: Session) -> None:
        incident(session, last_seen_at=NOW - 9 * HOUR * 24)
        session.commit()

        [line] = run(session, "cleanup_candidates").lines

        assert "stays open" not in line
        assert "would resolve" in line


class TestWhoIs:
    def test_an_address_is_given_the_name_its_owner_gave_it(
        self, session: Session, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(names, "resolver", {str(PUBLIC): "scanner-17.example.net"}.get)

        found = run(session, "who_is", Args(name=str(PUBLIC)))

        assert found.lines == [
            f"{PUBLIC} is called scanner-17.example.net by its reverse DNS record."
        ]
        assert found.summary == f"the name of {PUBLIC}"

    def test_an_address_with_no_name_says_so(self, session: Session) -> None:
        found = run(session, "who_is", Args(name=str(PUBLIC)))

        assert "has no name" in found.lines[0]
        assert found.summary == f"no name for {PUBLIC}"

    def test_an_address_on_the_home_network_is_not_looked_up(self, session: Session) -> None:
        found = run(session, "who_is", Args(name=str(HOME)))

        assert found.summary == f"{HOME} isn't on the internet"

    def test_without_an_address_it_asks_for_one(self, session: Session) -> None:
        assert run(session, "who_is").summary == "no address given"


class TestAttackChains:
    def test_an_attack_across_two_devices_is_told_with_how_sure_each_link_is(
        self, session: Session
    ) -> None:
        chain = IncidentChain(
            device=DEVICE,
            first_seen_at=NOW - 3 * HOUR,
            last_seen_at=NOW - HOUR,
            confirmed=False,
            steps=2,
        )
        session.add(chain)
        session.flush()
        attacker = incident(
            session,
            title="Exploit from the internet",
            first_seen_at=NOW - 3 * HOUR,
            chain_id=chain.id,
            chain_role="attacker",
            chain_link="confirmed",
            chain_reason="ET EXPLOIT, aimed at the device.",
        )
        callout = incident(
            session,
            subject="198.51.100.9",
            title="The device called out",
            first_seen_at=NOW - 2 * HOUR,
            chain_id=chain.id,
            chain_role="callout",
            chain_link="inferred",
            chain_reason="It called out, and this link is inferred.",
        )
        session.commit()

        found = run(session, "attack_chains")

        assert (
            found.lines[0]
            == f"[chain {chain.id}] an attack on {DEVICE}, inferred, which is a guess, 2 steps:"
        )
        assert (
            f"- [incident {attacker.id}] attacker (confirmed): Exploit from the internet."
            in found.lines[1]
        )
        assert f"- [incident {callout.id}] callout (inferred)" in found.lines[2]
        assert {ref.key for ref in found.refs} == {str(attacker.id), str(callout.id)}
        assert found.summary == "1 attack across two devices"

    def test_a_confirmed_chain_says_so(self, session: Session) -> None:
        session.add(
            IncidentChain(
                device=DEVICE,
                first_seen_at=NOW - HOUR,
                last_seen_at=NOW - HOUR,
                confirmed=True,
                steps=0,
            )
        )
        session.commit()

        [line] = run(session, "attack_chains").lines

        assert ", confirmed, 0 steps:" in line

    def test_without_any_it_says_so(self, session: Session) -> None:
        found = run(session, "attack_chains", Args(limit=3))

        assert found.summary == "no chains"

    def test_an_old_chain_is_not_listed(self, session: Session) -> None:
        session.add(
            IncidentChain(
                device=DEVICE,
                first_seen_at=NOW - 30 * 24 * HOUR,
                last_seen_at=NOW - 30 * 24 * HOUR,
                confirmed=True,
                steps=2,
            )
        )
        session.commit()

        assert run(session, "attack_chains").summary == "no chains"


class TestTrusted:
    def test_what_the_owner_trusts_is_listed_with_why_and_how_often_it_was_applied(
        self, session: Session
    ) -> None:
        safe = VerdictRule(verdict="not_suspicious", address=PUBLIC, note="My own scanner")
        low = VerdictRule(verdict="low_priority", signature="ET SCAN x")
        session.add_all([safe, low, VerdictRule(verdict="threat", address=HOME)])
        session.commit()

        found = run(session, "trusted")

        assert found.lines == [
            f"[trust {low.id}] Every “ET SCAN x” alert is trusted as low priority, "
            "applied to 0 signals",
            f"[trust {safe.id}] Everything about {PUBLIC} is trusted as safe, "
            "applied to 0 signals: My own scanner",
        ]
        assert found.summary == "2 trust decisions"

    def test_with_nothing_trusted_it_says_so(self, session: Session) -> None:
        found = run(session, "trusted", Args(limit=3))

        assert found.summary == "nothing is trusted"


class TestUnclassifiedIncidents:
    def waiting(self, session: Session, count: int) -> list[Incident]:
        found = [
            incident(session, subject=f"198.51.100.{number}", title=f"Scan {number}")
            for number in range(1, count + 1)
        ]
        session.commit()
        return found

    def test_a_batch_is_the_oldest_waiting_with_how_many_are_left(self, session: Session) -> None:
        found = self.waiting(session, 7)

        result = run(session, "unclassified_incidents", Args(limit=3))

        assert [line.split("]")[0] for line in result.lines[:3]] == [
            f"[incident {item.id}" for item in found[:3]
        ]
        assert result.lines[3] == (
            f"4 more incidents wait after incident {found[2].id}: ask again with id "
            f"{found[2].id} for the next batch."
        )
        assert [ref.key for ref in result.refs] == [str(item.id) for item in found[:3]]
        assert result.summary == "3 incidents to classify, 4 more after"

    def test_the_next_batch_starts_after_the_one_named(self, session: Session) -> None:
        found = self.waiting(session, 4)

        result = run(session, "unclassified_incidents", Args(limit=5, id=found[1].id))

        assert [ref.key for ref in result.refs] == [str(found[2].id), str(found[3].id)]
        assert result.lines[-1] == "These are the last ones waiting."
        assert result.summary == "2 incidents to classify, 0 more after"

    def test_five_are_a_batch_unless_asked_for_another_size(self, session: Session) -> None:
        self.waiting(session, 12)

        assert len(run(session, "unclassified_incidents").refs) == 5
        assert len(run(session, "unclassified_incidents", Args(limit=99)).refs) == 10

    def test_judged_and_settled_incidents_and_denied_proposals_are_left_out(
        self, session: Session
    ) -> None:
        keep, judged, settled, denied = self.waiting(session, 4)
        judged.verdict = "not_suspicious"
        settled.status = "resolved"
        denials.record(session, "verdict", "not_suspicious", [denied.id], NOW)
        session.commit()

        result = run(session, "unclassified_incidents")

        assert [ref.key for ref in result.refs] == [str(keep.id)]

    def test_a_denial_stops_standing_when_the_incident_moves_on(self, session: Session) -> None:
        found = self.waiting(session, 1)[0]
        denials.record(session, "verdict", "not_suspicious", [found.id], NOW)
        found.status = "investigating"
        session.commit()

        assert [ref.key for ref in run(session, "unclassified_incidents").refs] == [str(found.id)]

    def test_with_none_waiting_it_says_so_and_where_it_looked_from(self, session: Session) -> None:
        first = run(session, "unclassified_incidents")
        found = self.waiting(session, 1)[0]
        later = run(session, "unclassified_incidents", Args(id=found.id))

        assert first.lines == ["No open incident is waiting to be judged."]
        assert later.lines == [
            f"No open incident after incident {found.id} is waiting to be judged."
        ]
        assert first.summary == later.summary == "nothing to classify"

    def test_a_negative_number_starts_from_the_first(self, session: Session) -> None:
        self.waiting(session, 2)

        assert len(run(session, "unclassified_incidents", Args(id=-5)).refs) == 2


class TestBaselines:
    def learned(self, session: Session, settings: Settings) -> None:
        feed(session, settings, days=15, until=NOW)
        traffic_baselines.learn(session, NOW)

    def test_with_no_counters_it_says_nothing_is_learned(self, session: Session) -> None:
        found = run(session, "baseline_for_interface")

        assert found.summary == "no counters"

    def test_with_counters_but_nothing_learned_it_says_how_long_it_takes(
        self, session: Session, settings: Settings
    ) -> None:
        feed(session, settings, days=2, until=NOW)

        found = run(session, "baseline_for_interface")

        assert found.summary == "nothing learned"
        assert "weeks" in found.lines[0]

    def test_an_interface_is_described_by_its_busiest_and_quietest_hours(
        self, session: Session, settings: Settings
    ) -> None:
        self.learned(session, settings)

        found = run(session, "baseline_for_interface", Args(name="IGC0"))

        assert found.summary == "1 interface baseline"
        assert found.refs == []
        [line] = found.lines
        assert line.startswith("[interface igc0] received: busiest hour ")
        assert "200.0 MB" in line
        assert "nothing unusual lately" in line
        assert f"for this hour ({NOW.hour:02d}:00 UTC)" in line

    def test_an_interface_that_is_not_named_is_not_described(
        self, session: Session, settings: Settings
    ) -> None:
        self.learned(session, settings)

        found = run(session, "baseline_for_interface", Args(name="em7"))

        assert found.summary == "nothing learned"

    def test_every_interface_is_described_when_none_is_named_and_unusual_hours_are_said(
        self, session: Session, settings: Settings
    ) -> None:
        self.learned(session, settings)
        deviate(session, settings)

        found = run(session, "baseline_for_interface", Args(limit=1))

        assert found.summary == "1 interface baseline"
        assert "unusual hours lately:" in found.lines[0]
        assert "900.0 MB against 200.0 MB usual" in found.lines[0]

    def test_it_leaves_out_the_hour_that_is_not_learned(
        self, session: Session, settings: Settings
    ) -> None:
        self.learned(session, settings)
        session.execute(
            delete(TrafficBaseline).where(
                TrafficBaseline.bucket == traffic_baselines.ANY_DAY + NOW.hour
            )
        )
        session.commit()

        found = run(session, "baseline_for_interface", Args(name="igc0"))

        assert "for this hour" not in found.lines[0]

    def known(self, session: Session, client: str = DEVICE, places: int = 25) -> None:
        began = NOW - timedelta(days=10)
        session.add_all(
            KnownDestination(
                client=ip_address(client),
                network=ip_network(f"198.51.{index}.0/24"),
                port=443 if index else 0,
                first_seen_at=began,
                last_seen_at=NOW - HOUR,
                hits=places - index,
                expected=index == 1,
            )
            for index in range(places)
        )
        session.commit()

    def test_a_device_needs_a_name(self, session: Session) -> None:
        found = run(session, "usual_destinations_for_device", Args(name="  "))

        assert found.summary == "no device named"

    def test_nothing_is_said_of_a_device_that_nothing_is_known_of(self, session: Session) -> None:
        assert run(session, "usual_destinations_for_device", Args(name=DEVICE)).summary == (
            "nothing learned"
        )
        assert run(session, "usual_destinations_for_device", Args(name="fridge")).summary == (
            "nothing learned"
        )

    def test_a_device_is_found_by_address_with_its_most_visited_places(
        self, session: Session
    ) -> None:
        self.known(session)

        found = run(session, "usual_destinations_for_device", Args(name=DEVICE, limit=2))

        assert found.summary == "1 device baseline"
        [line] = found.lines
        assert line.startswith(f"[device {DEVICE}] talks to 25 places (1 expected)")
        assert "enough is known to call a new place unusual" in line
        assert "198.51.1.0/24 port 443, 24 times" in line
        assert "expected" in line
        assert "198.51.3.0/24" not in line

    def test_a_device_is_found_by_its_name_and_a_new_one_is_not_yet_judged(
        self, session: Session
    ) -> None:
        nas = Device(
            mac="aa:bb:cc:00:00:01",
            hostname="nas",
            first_seen_at=NOW - 30 * HOUR,
            last_seen_at=NOW - HOUR,
        )
        session.add(nas)
        session.flush()
        session.add(
            DeviceAddress(
                device_id=nas.id,
                address=ip_address(DEVICE),
                first_seen_at=NOW - HOUR,
                last_seen_at=NOW - HOUR,
            )
        )
        self.known(session, places=2)

        found = run(session, "usual_destinations_for_device", Args(name="nas"))

        assert "(nas)" in found.lines[0]
        assert "too little is known to judge" in found.lines[0]

    def test_the_strictest_provider_sees_stand_ins_for_the_device_and_its_places(
        self, session: Session
    ) -> None:
        self.known(session)
        shown = redactor(session, Level.STRICT)

        found = run(
            session,
            "usual_destinations_for_device",
            Args(name=shown.address(DEVICE)),
            shown=shown,
        )

        assert DEVICE not in found.lines[0]
        assert "198.51.1.0/24" not in found.lines[0]
        assert shown.address(DEVICE) in found.lines[0]


class TestScanners:
    SCANNER = "45.33.32.156"

    def test_the_history_of_an_address_that_scanned_is_given(self, session: Session) -> None:
        session.add(source(self.SCANNER, "scanner", scans=6, days=3, ports=20))
        session.flush()

        found = run(session, "scanners", Args(name=self.SCANNER))

        assert found.summary == f"the scanning history of {self.SCANNER}"
        assert "known scanner" in found.lines[0]

    def test_an_address_never_seen_scanning_has_no_history(self, session: Session) -> None:
        session.add(source(self.SCANNER, "watching", scans=0))
        session.flush()

        for name in (self.SCANNER, "45.33.32.157"):
            found = run(session, "scanners", Args(name=name))

            assert found.summary == f"no scanning history for {name}"

    def test_something_that_is_not_an_address_is_asked_for_again(self, session: Session) -> None:
        found = run(session, "scanners", Args(name="not an address"))

        assert found.summary == "no address"

    def test_without_an_address_those_that_turned_come_before_the_known_scanners(
        self, session: Session
    ) -> None:
        session.add_all(
            [
                source(self.SCANNER, "scanner", scans=6),
                source("45.33.32.157", "turned", scans=4, escalations=1),
                source("45.33.32.158", "watching", scans=1),
            ]
        )
        session.flush()

        found = run(session, "scanners")

        assert found.summary == "the scanners AresGate has learned"
        assert found.lines[0].startswith("Scanned, then tried to get in")
        assert "45.33.32.157" in found.lines[1]
        assert found.lines[2].startswith("Known scanners")
        assert self.SCANNER in found.lines[3]
        assert not any("45.33.32.158" in line for line in found.lines)

    def test_with_nothing_learned_it_says_so(self, session: Session) -> None:
        assert run(session, "scanners").summary == "no scanners learned"

    def test_the_strictest_provider_sees_a_stand_in_for_the_address(self, session: Session) -> None:
        session.add(source(self.SCANNER, "scanner", scans=6))
        session.flush()
        shown = redactor(session, Level.STRICT)

        found = run(session, "scanners", shown=shown)

        assert self.SCANNER not in " ".join(found.lines)
