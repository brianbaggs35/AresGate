"""What the AI is told beyond the incident itself: earlier incidents about the same addresses and
names, what the services say of the names, and the wait for the services before a first reading."""

from datetime import timedelta
from ipaddress import ip_address
from typing import Any

from sqlalchemy.orm import Session

from app.ai import known, triage
from app.ai.redaction import Level, Redactor
from app.config import Settings
from app.incidents import wire
from app.intel import otx, subjects, virustotal, waiting
from app.intel import store as intel_store
from app.models import Incident, IntegrationConnection, IntelLookup, utcnow
from tests.test_ai_service import NOW
from tests.test_ai_triage import (
    DEVICE,
    incident,
    kept,
    ready,
    signals,
    with_level,
)

# Documentation addresses (203.0.113.0/24 and the like) are not on the internet, so no service is
# asked about them; these are.
ATTACK = "45.33.32.156"
OTHER = "93.184.216.34"


def main(session: Session, **changes: object) -> Incident:
    """The incident being read, about the attacker and the device it touched."""
    fields: dict[str, object] = {
        "subject": ATTACK,
        "title": f"Scan from {ATTACK}",
        "addresses": [ip_address(ATTACK), ip_address(DEVICE)],
    }
    fields.update(changes)
    return incident(session, **fields)


def earlier(session: Session, days: int = 3, **changes: object) -> Incident:
    """An incident that went on ``days`` days before now, about the attacker."""
    when = utcnow() - timedelta(days=days)
    fields: dict[str, object] = {
        "subject": ATTACK,
        "title": f"Scan from {ATTACK}",
        "addresses": [ip_address(ATTACK), ip_address(DEVICE)],
        "first_seen_at": when - timedelta(hours=1),
        "last_seen_at": when,
        "status": "dismissed",
    }
    fields.update(changes)
    return incident(session, **fields)


def with_wire(session: Session, found: Incident, **said: dict[str, str]) -> None:
    signals(
        session,
        found,
        1,
        evidence={"facts": [], "tags": [], "mitre": [], "indicators": [], "wire": said},
    )


def prompt(session: Session, found: Incident, level: Level = Level.BALANCED) -> str:
    return triage.prompt_for(session, found, Redactor(session, level, NOW))


class TestTheNamesOnTheWire:
    def test_the_names_a_client_asked_for_looked_up_or_saw_are_each_one_once(self) -> None:
        seen = wire.Wire(
            certificates=[
                wire.CertificateSeen({"sni": "Update.Example.com"}, None, 1, None),
                wire.CertificateSeen({"subject": "no name"}, None, 1, None),
            ],
            requests=[wire.RequestSeen({"host": "update.example.com."}, None, 1)],
            lookups=[
                wire.LookupSeen({"name": "cdn.example.org"}, 1),
                wire.LookupSeen({"name": "printer.local"}, 1),
                wire.LookupSeen({"name": "203.0.113.5"}, 1),
                wire.LookupSeen({"name": OTHER}, 1),
            ],
            banners=[],
            dump=[],
            payload="",
            notes=[],
        )
        assert known.names_of(seen) == ["update.example.com", "cdn.example.org"]


class TestEarlierIncidents:
    def test_an_earlier_incident_about_the_same_address_andhow_it_ended_is_told(
        self, session: Session
    ) -> None:
        before = earlier(session, verdict="not_suspicious")
        kept(session, before, classification="probe", confidence=88)
        found = main(session)

        said = prompt(session, found)

        assert known.EARLIER_HEADING in said
        assert f"Scan from {ATTACK}" in said
        assert f"shares {ATTACK}" in said
        assert "the owner called it not suspicious" in said
        assert "the AI read it as probe (88% sure)" in said
        assert "it is dismissed" in said

    def test_the_incident_itself_and_ones_about_other_addresses_are_not(
        self, session: Session
    ) -> None:
        found = main(session)
        earlier(session, subject=OTHER, addresses=[ip_address(OTHER), ip_address(DEVICE)])

        assert (
            known.earlier_lines(session, found, [], Redactor(session, Level.LOCAL, NOW), NOW) == []
        )

    def test_an_address_on_the_home_network_alone_is_no_reason(self, session: Session) -> None:
        found = main(session, addresses=[ip_address(DEVICE)])
        earlier(session, addresses=[ip_address(DEVICE)])

        assert known.earlier(session, found, [], utcnow()) == []

    def test_one_that_is_too_old_is_left_out(self, session: Session) -> None:
        found = main(session)
        earlier(session, days=known.LOOKBACK.days + 5)

        assert known.earlier(session, found, [], utcnow()) == []

    def test_an_earlier_incident_that_saw_the_same_name_is_told_too(self, session: Session) -> None:
        before = earlier(session, subject=OTHER, addresses=[ip_address(OTHER)], title="Odd lookups")
        with_wire(session, before, lookup={"name": "Cdn.Example.org."})
        found = main(session)

        [item] = known.earlier(session, found, ["cdn.example.org"], utcnow())

        assert item.incident.id == before.id
        assert item.shared == ["cdn.example.org"]

    def test_one_that_shares_an_address_and_a_name_is_told_once_with_both(
        self, session: Session
    ) -> None:
        before = earlier(session)
        with_wire(session, before, certificate={"sni": "cdn.example.org"})
        found = main(session)

        [item] = known.earlier(session, found, ["cdn.example.org"], utcnow())

        assert item.shared == [ATTACK, "cdn.example.org"]

    def test_only_the_newest_few_are_told_of(self, session: Session) -> None:
        for days in range(1, known.MAX_EARLIER + 4):
            earlier(session, days=days)
        found = main(session)

        listed = known.earlier(session, found, [], utcnow())

        assert len(listed) == known.MAX_EARLIER
        assert listed[0].incident.last_seen_at > listed[-1].incident.last_seen_at

    def test_without_a_reading_or_a_verdict_it_says_where_it_stands(self, session: Session) -> None:
        earlier(session, status="resolved")
        found = main(session)

        [item] = known.earlier(session, found, [], utcnow())

        assert known.how_it_ended(item) == "it is resolved"

    def test_the_address_is_a_stand_in_where_the_level_hides_addresses(
        self, session: Session
    ) -> None:
        earlier(session)
        found = main(session)

        said = prompt(session, found, Level.STRICT)

        assert "shares EXT_" in said
        assert f"shares {ATTACK}" not in said


class TestWhatTheServicesSayOfTheNames:
    def keep(self, session: Session, provider: str, name: str, answer: Any) -> None:
        intel_store.keep(session, provider, subjects.parse(name), answer, NOW)

    def with_name(self, session: Session) -> Incident:
        found = main(session)
        with_wire(session, found, certificate={"sni": "bad.example.net"})
        return found

    def test_what_virustotal_says_of_a_name_is_given_to_the_ai(self, session: Session) -> None:
        found = self.with_name(session)
        report = virustotal.Report(
            malicious=7,
            suspicious=0,
            harmless=50,
            undetected=20,
            reputation=-30,
            analysed_at=NOW - timedelta(days=1),
            country=None,
            owner="Example Registrar",
            asn=None,
        )
        self.keep(session, virustotal.PROVIDER, "bad.example.net", virustotal.Reported(report))

        said = prompt(session, found)

        assert "What VirusTotal says of the names involved:" in said
        assert "- bad.example.net: 7 of 77 engines flag it as malicious" in said
        assert "owner Example Registrar" in said

    def test_what_otx_says_of_a_name_is_given_to_the_ai(self, session: Session) -> None:
        found = self.with_name(session)
        report = otx.Report(
            malicious=2,
            suspicious=1,
            harmless=0,
            undetected=0,
            reputation=0,
            analysed_at=NOW - timedelta(days=1),
            country=None,
            owner=None,
            asn=None,
            details=((otx.MALWARE, "Examplebot"),),
        )
        self.keep(session, otx.PROVIDER, "bad.example.net", otx.Reported(report))

        said = prompt(session, found)

        assert "What AlienVault OTX says of the names involved:" in said
        assert "- bad.example.net: named by 3 pulses" in said
        assert "malware Examplebot" in said

    def test_a_name_nobody_reported_adds_nothing(self, session: Session) -> None:
        found = self.with_name(session)
        self.keep(session, virustotal.PROVIDER, "bad.example.net", virustotal.Unknown())

        said = prompt(session, found)

        assert "of the names involved" not in said

    def test_the_ai_is_told_to_use_the_history_and_the_names(self) -> None:
        assert "Where earlier incidents about the same internet addresses" in triage.SYSTEM
        assert "Where VirusTotal or OTX is given for a name" in triage.SYSTEM


def connect(session: Session, integration: str = "virustotal", base: str = "") -> None:
    session.add(
        IntegrationConnection(
            integration=integration,
            connection="api",
            base_url=base or "https://www.virustotal.com",
            tls_mode="system",
            options={"tier": "free"},
            last_success_at=utcnow(),
        )
    )
    session.commit()


def answer(session: Session, address: str, provider: str = virustotal.PROVIDER) -> None:
    intel_store.keep(
        session, provider, subjects.of_address(ip_address(address)), virustotal.Unknown(), utcnow()
    )


def asked(session: Session, address: str, outcome: str) -> None:
    session.add(
        IntelLookup(
            provider=virustotal.PROVIDER,
            address=ip_address(address),
            kind="ip",
            requested_at=utcnow(),
            outcome=outcome,
        )
    )
    session.flush()


class TestWaitingForTheServices:
    def filed(self, session: Session, **changes: object) -> Incident:
        return main(session, created_at=utcnow(), **changes)

    def test_an_address_a_service_has_still_to_answer_about_is_coming(
        self, session: Session
    ) -> None:
        connect(session)
        found = self.filed(session)

        assert waiting.coming(session, found, utcnow())

    def test_nothing_is_coming_without_a_connected_service(self, session: Session) -> None:
        found = self.filed(session)

        assert not waiting.coming(session, found, utcnow())

    def test_nothing_is_coming_from_a_service_that_was_never_tested(self, session: Session) -> None:
        connect(session)
        row = session.query(IntegrationConnection).one()
        row.last_success_at = None
        found = self.filed(session)

        assert not waiting.coming(session, found, utcnow())

    def test_nothing_is_coming_once_every_address_has_an_answer(self, session: Session) -> None:
        connect(session)
        answer(session, ATTACK)
        found = self.filed(session)

        assert not waiting.coming(session, found, utcnow())

    def test_a_lookup_that_failed_is_not_waited_for_but_one_in_flight_is(
        self, session: Session
    ) -> None:
        connect(session)
        found = self.filed(session)
        asked(session, ATTACK, "pending")
        assert waiting.coming(session, found, utcnow())

        asked(session, ATTACK, "failed")

        assert not waiting.coming(session, found, utcnow())

    def test_a_service_held_by_its_own_limit_is_not_waited_for(self, session: Session) -> None:
        connect(session)
        asked(session, OTHER, "limited")
        found = self.filed(session)

        assert not waiting.coming(session, found, utcnow())

    def test_an_address_on_the_home_network_or_the_homes_own_is_not_waited_for(
        self, session: Session
    ) -> None:
        connect(session)
        found = self.filed(session, addresses=[ip_address(DEVICE)])

        assert not waiting.coming(session, found, utcnow())

    def test_a_service_that_takes_only_ipv4_is_not_waited_for_about_an_ipv6_address(
        self, session: Session
    ) -> None:
        connect(session, "greynoise", "https://api.greynoise.io")
        found = self.filed(session, addresses=[ip_address("2001:db8::5")])

        assert not waiting.coming(session, found, utcnow())

    def test_a_first_reading_waits_a_while_but_not_for_a_critical_incident_or_an_old_one(
        self, session: Session
    ) -> None:
        connect(session)
        now = utcnow()
        found = self.filed(session)
        critical = self.filed(session, subject="critical", severity=4)
        old = main(session, subject="old", created_at=now - waiting.HOLD - timedelta(minutes=1))

        assert waiting.held(session, found, now, critical_from=4)
        assert not waiting.held(session, critical, now, critical_from=4)
        assert not waiting.held(session, old, now, critical_from=4)


class TestWhichAreReadWhenTheServicesHaveSpoken:
    def at_level(self, session: Session, settings: Settings, level: str = "medium") -> None:
        ready(session, settings)
        with_level(session, level)
        connect(session)

    def test_a_new_incident_is_not_read_until_the_services_have_answered(
        self, session: Session, settings: Settings
    ) -> None:
        self.at_level(session, settings)
        found = main(session, created_at=utcnow())
        assert triage.plan(session, utcnow()) == []

        answer(session, ATTACK)

        assert triage.plan(session, utcnow()) == [found.id]

    def test_one_that_waits_does_not_hold_up_the_ones_behind_it(
        self, session: Session, settings: Settings
    ) -> None:
        self.at_level(session, settings)
        main(session, subject="waiting", severity=3, created_at=utcnow())
        ready_one = incident(
            session,
            subject=OTHER,
            addresses=[ip_address(DEVICE)],
            severity=2,
            created_at=utcnow(),
        )

        assert triage.plan(session, utcnow()) == [ready_one.id]

    def test_one_that_was_read_is_read_again_when_a_service_reports_after_it(
        self, session: Session, settings: Settings
    ) -> None:
        self.at_level(session, settings)
        answer(session, ATTACK)
        found = main(session, signal_count=3)
        kept(session, found, signals_read=3, read_at=utcnow() - timedelta(minutes=30))
        assert triage.plan(session, utcnow()) == []

        report = virustotal.Report(
            malicious=5,
            suspicious=0,
            harmless=1,
            undetected=1,
            reputation=-5,
            analysed_at=utcnow(),
            country=None,
            owner=None,
            asn=None,
        )
        intel_store.keep(
            session,
            otx.PROVIDER,
            subjects.of_address(ip_address(ATTACK)),
            virustotal.Reported(report),
            utcnow(),
        )
        session.flush()

        assert triage.plan(session, utcnow()) == [found.id]

    def test_an_answer_that_came_before_the_reading_does_not_ask_for_another(
        self, session: Session, settings: Settings
    ) -> None:
        self.at_level(session, settings)
        found = main(session, signal_count=3)
        report = virustotal.Report(
            malicious=5,
            suspicious=0,
            harmless=1,
            undetected=1,
            reputation=-5,
            analysed_at=utcnow(),
            country=None,
            owner=None,
            asn=None,
        )
        intel_store.keep(
            session,
            virustotal.PROVIDER,
            subjects.of_address(ip_address(ATTACK)),
            virustotal.Reported(report),
            utcnow() - timedelta(hours=2),
        )
        kept(session, found, signals_read=3, read_at=utcnow() - timedelta(minutes=30))

        assert triage.plan(session, utcnow()) == []

    def test_the_lowest_level_never_reads_one_twice_because_of_a_report(
        self, session: Session, settings: Settings
    ) -> None:
        self.at_level(session, settings, "low")
        found = main(session, severity=3, signal_count=3)
        kept(session, found, signals_read=3, read_at=utcnow() - timedelta(hours=2))
        answer(session, ATTACK)

        assert triage.plan(session, utcnow()) == []
