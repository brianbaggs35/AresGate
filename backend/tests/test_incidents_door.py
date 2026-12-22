"""What counts as only knocking at the door, and what an incident that only did is."""

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.events.event import NewEvent, Severity
from app.events.store import record as record_events
from app.incidents import attention, door, engine
from app.incidents.attention import Lane
from app.models import Incident, IncidentSignal, ThreatSettings
from app.probes import learning
from app.threats import explain
from app.threats import settings as threat_settings
from app.threats.settings import Tuning
from tests.test_probes_learning import source

NOW = datetime(2026, 12, 22, 12, tzinfo=UTC)
OUTSIDE = "93.184.216.34"
INSIDE = "192.168.1.10"


def signal(signature: str, **changes: Any) -> IncidentSignal:
    fields: dict[str, Any] = {
        "kind": "alert",
        "source": "opnsense",
        "signature": signature,
        "summary": f"{signature} (allowed): tcp {OUTSIDE}:4000 to {INSIDE}:22",
        "src_address": ip_address(OUTSIDE),
        "dst_address": ip_address(INSIDE),
        **changes,
    }
    return IncidentSignal(**fields)


@pytest.mark.parametrize(
    "signature",
    [
        "ET SCAN Potential SSH Scan",
        "ET CINS Active Threat Intelligence Poor Reputation IP group 12",
        "ET DROP Spamhaus DROP Listed Traffic Inbound group 3",
        "ET COMPROMISED Known Compromised or Hostile Host Traffic group 1",
        "ET TOR Known Tor Exit Node Traffic group 9",
        "firewallservices/pf-scan-multi_ports",
    ],
)
def test_scans_and_reputation_hits_only_knock(signature: str) -> None:
    assert door.is_knocking(signal(signature))


def test_a_ban_only_knocks() -> None:
    assert door.is_knocking(signal("crowdsecurity/ssh-bf", kind="decision"))


def test_what_was_blocked_only_knocks() -> None:
    blocked = signal("ET EXPLOIT Log4j RCE Attempt", summary="ET EXPLOIT Log4j (blocked): tcp")

    assert door.is_knocking(blocked)


@pytest.mark.parametrize(
    ("signature", "changes"),
    [
        ("ET EXPLOIT Log4j RCE Attempt", {}),
        ("ET SCAN Probe for CVE-2024-1234 exploit", {}),
        ("Brute force on ssh", {}),
        ("ET MALWARE Cobalt Strike Beacon (blocked)", {}),
        ("sshd: authentication success after scan", {}),
        ("ET SCAN Potential SSH Scan OUTBOUND", {}),
        ("ET POLICY Something unusual", {}),
        ("ET SCAN Potential SSH Scan", {"src_address": ip_address(INSIDE)}),
        ("ET SCAN Potential SSH Scan", {"src_address": None}),
    ],
)
def test_whatever_is_more_is_not_knocking(signature: str, changes: dict[str, Any]) -> None:
    assert not door.is_knocking(signal(signature, **changes))


def event(number: int, signature: str, **changes: Any) -> NewEvent:
    fields: dict[str, Any] = {
        "source": "opnsense",
        "connection": "suricata",
        "kind": "alert",
        "severity": Severity.MEDIUM,
        "occurred_at": NOW - timedelta(minutes=10) + timedelta(seconds=number),
        "identity": (f"door-{number}",),
        "summary": f"{signature} (allowed): tcp {OUTSIDE}:4000 to {INSIDE}:22",
        "signature": signature,
        "src_address": OUTSIDE,
        "dst_address": INSIDE,
        "dst_port": 22,
        **changes,
    }
    return NewEvent(**fields)


def filed(session: Session, settings: Any, *events: NewEvent) -> Incident:
    record_events(session, settings, list(events), NOW - timedelta(minutes=1))
    engine.correlate(session, NOW)
    session.flush()
    return session.scalars(select(Incident).where(Incident.subject == OUTSIDE)).one()


def lane(session: Session, incident: Incident) -> Lane | None:
    """The lane, asked in Python and of the database, which have to agree."""
    session.flush()
    tuning = threat_settings.load(session)
    found = attention.lane_of(incident, tuning=tuning)
    for name, clause in attention.lane_clauses(tuning=tuning).items():
        holds = session.scalar(select(Incident.id).where(Incident.id == incident.id, clause))
        assert (holds is not None) == (name is found), name
    return found


class TestAnIncidentAtTheDoor:
    def sweep(self, session: Session, settings: Any) -> Incident:
        """A scan that two programs saw and that was banned: sure enough to be a threat."""
        return filed(
            session,
            settings,
            event(1, "ET SCAN Potential SSH Scan", severity=Severity.HIGH),
            event(2, "ssh scan", source="wazuh", connection="indexer"),
            event(3, "crowdsecurity/port-scan", source="crowdsec", kind="decision"),
        )

    def test_is_background_however_sure_the_rules_are(
        self, session: Session, settings: Any
    ) -> None:
        found = self.sweep(session, settings)

        assert found.knocking is True
        assert found.confidence >= Tuning().threat_from
        assert lane(session, found) is Lane.BACKGROUND
        [why] = explain.why(found, attention.NEEDS_YOU_FROM, Tuning())
        assert why.startswith("An address on the internet only tried the door")

    def test_is_a_threat_again_with_the_switch_off(self, session: Session, settings: Any) -> None:
        found = self.sweep(session, settings)
        session.add(ThreatSettings(id=1, quiet_knocking=False))

        assert lane(session, found) is Lane.THREAT

    @pytest.mark.parametrize(
        "changes",
        [
            {"verdict": "threat"},
            {"severity": Severity.CRITICAL},
            {"stages": ["recon", "foothold"]},
            {"ai_class": "compromise", "ai_confidence": 90},
        ],
    )
    def test_is_shown_when_something_says_more(
        self, session: Session, settings: Any, changes: dict[str, Any]
    ) -> None:
        found = self.sweep(session, settings)
        for name, value in changes.items():
            setattr(found, name, value)

        assert lane(session, found) is Lane.THREAT

    @pytest.mark.parametrize(
        "changes",
        [
            {"ai_class": "attack", "ai_confidence": 90},
            {"ai_class": "compromise", "ai_confidence": 20},
        ],
    )
    def test_stays_back_for_less_than_that(
        self, session: Session, settings: Any, changes: dict[str, Any]
    ) -> None:
        found = self.sweep(session, settings)
        for name, value in changes.items():
            setattr(found, name, value)

        assert lane(session, found) is Lane.BACKGROUND

    def test_a_blocked_exploit_after_a_scan_is_not_a_chain_to_ask_about(
        self, session: Session, settings: Any
    ) -> None:
        found = filed(
            session,
            settings,
            event(1, "ET SCAN Potential SSH Scan"),
            event(
                2,
                "ET EXPLOIT Log4j RCE Attempt",
                summary="ET EXPLOIT Log4j RCE Attempt (blocked): tcp",
            ),
        )

        assert found.stages == ["recon", "access"]
        assert lane(session, found) is Lane.BACKGROUND

    def test_one_signal_that_did_more_brings_all_of_it_back(
        self, session: Session, settings: Any
    ) -> None:
        found = filed(
            session,
            settings,
            event(1, "ET SCAN Potential SSH Scan"),
            event(2, "ET EXPLOIT Log4j RCE Attempt"),
            event(3, "ET SCAN Potential SSH Scan"),
        )

        assert found.knocking is False
        assert lane(session, found) is Lane.THREAT

    def test_stays_as_it_was_judged_when_it_is_judged_again(
        self, session: Session, settings: Any
    ) -> None:
        found = self.sweep(session, settings)

        engine.reapply(session)

        assert found.knocking is True

    def test_one_from_before_is_told_from_its_signals(
        self, session: Session, settings: Any
    ) -> None:
        found = self.sweep(session, settings)
        found.knocking = None
        session.flush()

        result = engine.correlate(session, NOW)

        assert result.updated == 1
        assert found.knocking is True


@pytest.mark.parametrize("status", ["turned", "loud"])
def test_an_address_that_is_kept_loud_is_never_only_knocking(
    session: Session, settings: Any, status: str
) -> None:
    found = filed(
        session,
        settings,
        event(1, "ET SCAN Potential SSH Scan", severity=Severity.HIGH),
        event(2, "ssh scan", source="wazuh", connection="indexer"),
        event(3, "crowdsecurity/port-scan", source="crowdsec", kind="decision"),
    )
    session.add(source(OUTSIDE, status))
    session.flush()

    assert learning.refresh(session) >= 1
    session.refresh(found)

    assert found.knocking is False
    assert lane(session, found) is Lane.THREAT
