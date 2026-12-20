from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Incident, IntelSubject, ProbeSource, SystemInfo, utcnow
from app.probes import learning
from app.probes.learning import Evidence

NOW = utcnow()
BLOCK = "203.0.113.0/24"


def incident(subject: str = "203.0.113.9", **changes: Any) -> Incident:
    """An incident of an address on the internet that was only scanning, a day ago unless the
    changes say otherwise."""
    seen = changes.pop("seen", NOW - timedelta(hours=2))
    return Incident(
        **{
            "subject": subject,
            "title": "Scan",
            "severity": 1,
            "confidence": 20,
            "status": "open",
            "first_seen_at": seen,
            "last_seen_at": seen,
            "top_source": "opnsense",
            "top_summary": "ET SCAN Potential SSH Scan",
            "block": BLOCK,
            "activities": ["scan"],
            "stages": ["recon"],
            "ports": [22],
            "signal_count": 4,
            "updated_at": seen,
            **changes,
        }
    )


def source(address: str, status: str, **changes: Any) -> ProbeSource:
    """What is learned of an address, as it stands."""
    made = learning.new_source(address, BLOCK, NOW, NOW, NOW)
    made.status = status
    for name, value in changes.items():
        setattr(made, name, value)
    return made


def learned(session: Session, address: str = "203.0.113.9") -> ProbeSource:
    row = session.get(ProbeSource, address)
    assert row is not None
    return row


class TestJudge:
    def test_an_address_the_owner_says_to_keep_loud_is_loud_whatever_it_did(self) -> None:
        said = learning.judge(Evidence(scans=9, days=9, owner_call="loud"), BLOCK, 0, "scanner")

        assert said.status == learning.LOUD

    def test_an_address_the_owner_says_is_a_scanner_is_one_even_after_it_did_more(self) -> None:
        said = learning.judge(Evidence(scans=1, escalations=2, owner_call="scanner"), None, 0, None)

        assert said.status == learning.SCANNER
        assert "still shown" in said.reason

    @pytest.mark.parametrize(
        "evidence",
        [Evidence(scans=5, days=3, escalations=1), Evidence(scans=5, days=3)],
    )
    def test_an_address_that_went_beyond_scanning_has_turned_and_stays_so(
        self, evidence: Evidence
    ) -> None:
        before = learning.TURNED if not evidence.escalations else None

        said = learning.judge(evidence, BLOCK, 5, before)

        assert said.status == learning.TURNED
        assert "stays loud" in said.reason

    @pytest.mark.parametrize(
        ("evidence", "neighbours", "sign"),
        [
            (Evidence(scans=1, days=1, ports=10), 0, "10 different ports"),
            (Evidence(scans=3, days=1, ports=1), 0, "3 incidents on 1 different day"),
            (Evidence(scans=2, days=2, ports=1), 0, "2 incidents on 2 different days"),
            (Evidence(scans=1, days=1, internet_scanner=True), 0, "GreyNoise"),
            (Evidence(scans=1, days=1, ai_quiet=1), 0, "an AI that read"),
            (Evidence(scans=1, days=1), 3, f"3 other addresses of {BLOCK}"),
        ],
    )
    def test_enough_scanning_makes_a_scanner_and_says_why(
        self, evidence: Evidence, neighbours: int, sign: str
    ) -> None:
        said = learning.judge(evidence, BLOCK, neighbours, None)

        assert said.status == learning.SCANNER
        assert sign in said.reason

    @pytest.mark.parametrize(
        ("evidence", "neighbours"),
        [
            (Evidence(scans=1, days=1, ports=9), 2),
            (Evidence(scans=2, days=1, ports=1, others=4), 0),
            (Evidence(scans=0, days=0, internet_scanner=True), 0),
            (Evidence(scans=1, days=1), 3),
        ],
    )
    def test_too_little_is_only_watching(self, evidence: Evidence, neighbours: int) -> None:
        said = learning.judge(evidence, None if neighbours == 3 else BLOCK, neighbours, None)

        assert said.status == learning.WATCHING
        assert "not enough yet" in said.reason


class TestLearning:
    def test_learns_an_address_that_scanned_on_several_days_over_many_ports(
        self, session: Session
    ) -> None:
        session.add_all(
            [
                incident(seen=NOW - timedelta(days=2), ports=[22, 23]),
                incident(seen=NOW - timedelta(days=1), ports=[23, 80, 443]),
                incident(seen=NOW - timedelta(hours=1), ports=[8080], signal_count=10),
            ]
        )
        session.commit()

        changed = learning.learn(session, NOW)
        session.commit()

        assert changed == {"203.0.113.9"}
        row = learned(session)
        assert (row.status, row.scans, row.days, row.ports, row.signals) == ("scanner", 3, 3, 5, 18)
        assert (row.others, row.escalations, row.block) == (0, 0, BLOCK)
        assert "3 incidents on 3 different days" in row.reason
        assert row.first_seen_at == NOW - timedelta(days=2)
        assert row.last_seen_at == NOW - timedelta(hours=1)

    def test_watches_an_address_that_has_scanned_once(self, session: Session) -> None:
        session.add(incident())
        session.commit()

        assert learning.learn(session, NOW) == set()

        assert learned(session).status == learning.WATCHING

    def test_leaves_alone_addresses_with_nothing_to_learn(self, session: Session) -> None:
        session.add_all(
            [
                incident("10.0.0.5", block=None),
                incident("rule:wazuh:5710", block=None),
                incident("203.0.113.40", activities=[], stages=[]),
            ]
        )
        session.commit()

        learning.learn(session, NOW)

        assert list(session.scalars(select(ProbeSource))) == []

    def test_does_not_look_again_until_an_incident_changes(self, session: Session) -> None:
        session.add(incident(ports=list(range(20, 40))))
        session.commit()
        learning.learn(session, NOW)
        session.commit()
        learned(session).reason = "kept"
        session.commit()

        assert learning.learn(session, NOW + timedelta(minutes=1)) == set()
        assert learned(session).reason == "kept"

        changed = session.scalars(select(Incident)).one()
        changed.updated_at = NOW + timedelta(minutes=2)
        session.commit()
        learning.learn(session, NOW + timedelta(minutes=3))

        assert learned(session).reason != "kept"

    def test_marks_the_first_runs_done_once_every_incident_was_looked_at(
        self, session: Session
    ) -> None:
        session.add(incident(seen=NOW - timedelta(days=60)))
        session.commit()

        learning.learn(session, NOW)
        session.commit()

        assert session.get(SystemInfo, learning.BACKFILLED) is not None
        assert session.get(ProbeSource, "203.0.113.9") is not None

    def test_looks_only_at_recent_incidents_once_it_has_looked_at_all(
        self, session: Session
    ) -> None:
        session.add(SystemInfo(key=learning.BACKFILLED, value="done"))
        session.add_all(
            [
                incident("203.0.113.1", seen=NOW - timedelta(days=60)),
                incident("203.0.113.2", seen=NOW - timedelta(hours=1)),
            ]
        )
        session.commit()

        learning.learn(session, NOW)

        assert [row.address for row in session.scalars(select(ProbeSource))] == ["203.0.113.2"]

    def test_goes_on_through_a_big_backlog_a_batch_at_a_time(
        self, session: Session, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(learning, "BATCH", 2)
        session.add_all(incident(f"203.0.113.{n}", block=f"198.51.{n}.0/24") for n in range(1, 6))
        session.commit()

        for _ in range(2):
            learning.learn(session, NOW)
            session.commit()
        assert session.get(SystemInfo, learning.BACKFILLED) is None
        learning.learn(session, NOW)
        session.commit()
        learning.learn(session, NOW)
        session.commit()

        assert len(list(session.scalars(select(ProbeSource)))) == 5
        assert session.get(SystemInfo, learning.BACKFILLED) is not None

    def test_counts_what_goes_beyond_scanning_and_turns_the_address(self, session: Session) -> None:
        session.add_all(
            [
                incident(seen=NOW - timedelta(days=3)),
                incident(seen=NOW - timedelta(days=2)),
                incident(seen=NOW - timedelta(days=1)),
                incident(seen=NOW - timedelta(hours=1), stages=["recon", "access"]),
            ]
        )
        session.commit()

        learning.learn(session, NOW)

        row = learned(session)
        assert (row.status, row.scans, row.others, row.escalations) == ("turned", 3, 1, 1)
        assert row.escalated_at == NOW - timedelta(hours=1)

    @pytest.mark.parametrize(
        "changes",
        [
            {"stages": ["recon", "foothold"]},
            {"verdict": "threat"},
            {"chain_id": None, "ai_basis": "reading", "ai_class": "attack", "ai_confidence": 65},
            {"ai_basis": "reading", "ai_class": "compromise", "ai_confidence": 90},
        ],
    )
    def test_calls_an_incident_more_than_scanning_for_each_way_it_can_be(
        self, session: Session, changes: dict[str, Any]
    ) -> None:
        session.add_all([incident(ports=list(range(20, 40))), incident(**changes)])
        session.commit()

        learning.learn(session, NOW)

        assert learned(session).escalations == 1
        assert learned(session).status == learning.TURNED

    @pytest.mark.parametrize(
        "changes",
        [
            {"ai_basis": "reading", "ai_class": "attack", "ai_confidence": 64},
            {"ai_basis": "family", "ai_class": "attack", "ai_confidence": 99},
            {"activities": ["scan", "brute_force"]},
        ],
    )
    def test_does_not_turn_an_address_for_what_isnt_a_sign_of_it(
        self, session: Session, changes: dict[str, Any]
    ) -> None:
        session.add_all([incident(ports=list(range(20, 40))), incident(**changes)])
        session.commit()

        learning.learn(session, NOW)

        assert learned(session).escalations == 0
        assert learned(session).status == learning.SCANNER

    def test_counts_an_ai_that_read_it_as_a_probe(self, session: Session) -> None:
        session.add(incident(ai_basis="reading", ai_class="probe", ai_confidence=70))
        session.commit()

        learning.learn(session, NOW)

        assert learned(session).ai_quiet == 1
        assert learned(session).status == learning.SCANNER

    def test_is_helped_by_a_report_that_greynoise_has_seen_it_scan_the_internet(
        self, session: Session
    ) -> None:
        session.add_all([incident(), incident("203.0.113.10"), incident("203.0.113.11")])
        for address, details in (
            ("203.0.113.9", [{"label": "Classification", "value": "malicious"}]),
            ("203.0.113.10", [{"label": "Business service", "value": "Google DNS"}]),
        ):
            session.add(
                IntelSubject(
                    provider="greynoise",
                    kind="ip",
                    subject=address,
                    checked_at=NOW,
                    first_checked_at=NOW,
                    outcome="reported",
                    details=details,
                )
            )
        session.commit()

        learning.learn(session, NOW)

        assert learned(session).internet_scanner is True
        assert learned(session).status == learning.SCANNER
        assert learned(session, "203.0.113.10").internet_scanner is False
        assert learned(session, "203.0.113.10").status == learning.WATCHING
        assert learned(session, "203.0.113.11").status == learning.WATCHING

    def test_calls_the_neighbours_of_scanners_scanners(self, session: Session) -> None:
        session.add_all([incident(f"203.0.113.{n}", ports=list(range(20, 40))) for n in (1, 2, 3)])
        session.commit()
        learning.learn(session, NOW)
        session.add(incident("203.0.113.77"))
        session.commit()

        changed = learning.learn(session, NOW + timedelta(minutes=1))

        assert changed == {"203.0.113.77"}
        assert "3 other addresses" in learned(session, "203.0.113.77").reason
        assert learned(session, "203.0.113.1").status == learning.SCANNER

    def test_does_not_count_itself_among_its_neighbours(self, session: Session) -> None:
        session.add_all([incident(f"203.0.113.{n}", ports=list(range(20, 40))) for n in (1, 2, 3)])
        session.commit()

        learning.learn(session, NOW)
        session.commit()
        for row in session.scalars(select(ProbeSource)):
            row.learned_at = NOW - timedelta(days=1)
        session.commit()
        learning.learn(session, NOW + timedelta(minutes=1))

        assert all(row.status == learning.SCANNER for row in session.scalars(select(ProbeSource)))

    def test_keeps_what_it_learned_after_the_incidents_are_gone(self, session: Session) -> None:
        session.add_all([incident(seen=NOW - timedelta(days=n), ports=[n]) for n in (1, 2, 3)])
        session.commit()
        learning.learn(session, NOW)
        session.commit()
        for gone in session.scalars(select(Incident)):
            session.delete(gone)
        session.add(incident(seen=NOW))
        session.commit()

        learning.learn(session, NOW + timedelta(minutes=1))

        row = learned(session)
        assert (row.scans, row.days, row.ports, row.status) == (3, 3, 3, "scanner")

    def test_an_address_that_turned_stays_turned_until_the_owner_says_otherwise(
        self, session: Session
    ) -> None:
        session.add_all([incident(ports=list(range(20, 40))), incident(stages=["recon", "access"])])
        session.commit()
        learning.learn(session, NOW)
        session.commit()
        for gone in session.scalars(select(Incident).where(Incident.stages.contains(["access"]))):
            session.delete(gone)
        session.commit()
        learned(session).learned_at = NOW - timedelta(days=1)
        session.commit()

        learning.learn(session, NOW)
        assert learned(session).status == learning.TURNED

        row = learning.set_call(session, "203.0.113.9", "scanner", NOW)
        assert row is not None
        assert row.status == learning.SCANNER

    def test_has_nothing_to_say_of_an_address_with_no_incidents_and_no_row(
        self, session: Session
    ) -> None:
        assert learning.relearn(session, ["203.0.113.99"], NOW) == set()
        assert list(session.scalars(select(ProbeSource))) == []


class TestCalls:
    def test_makes_a_row_for_an_address_that_was_never_seen(self, session: Session) -> None:
        row = learning.set_call(session, "45.33.32.156", "loud", NOW)
        session.commit()

        assert row is not None
        assert (row.status, row.owner_call, row.owner_call_at) == ("loud", "loud", NOW)
        assert row.block == "45.33.32.0/24"

    def test_says_nothing_about_an_address_that_was_never_seen_and_is_given_no_word(
        self, session: Session
    ) -> None:
        assert learning.set_call(session, "198.51.100.7", None, NOW) is None

    def test_takes_the_word_back_and_leaves_it_to_what_was_learned(self, session: Session) -> None:
        session.add(incident(ports=list(range(20, 40))))
        session.commit()
        learning.learn(session, NOW)
        learning.set_call(session, "203.0.113.9", "loud", NOW)
        assert learned(session).status == learning.LOUD

        row = learning.set_call(session, "203.0.113.9", None, NOW)

        assert row is not None
        assert (row.status, row.owner_call, row.owner_call_at) == ("scanner", None, None)


class TestKept:
    def test_forgets_what_was_only_watched_for_a_month_and_what_was_learned_after_a_year(
        self, session: Session
    ) -> None:
        def row(address: str, status: str, age: timedelta, call: str | None = None) -> ProbeSource:
            made = learning.new_source(address, BLOCK, NOW - age, NOW - age, NOW)
            made.status = status
            made.owner_call = call
            return made

        session.add_all(
            [
                row("203.0.113.1", "watching", timedelta(days=31)),
                row("203.0.113.2", "watching", timedelta(days=29)),
                row("203.0.113.3", "scanner", timedelta(days=364)),
                row("203.0.113.4", "turned", timedelta(days=366)),
                row("203.0.113.5", "scanner", timedelta(days=400)),
                row("203.0.113.6", "watching", timedelta(days=90), "scanner"),
                row("203.0.113.7", "loud", timedelta(days=900)),
            ]
        )
        session.commit()
        session.get(ProbeSource, "203.0.113.5").owner_call = None  # type: ignore[union-attr]

        gone = learning.prune(session, NOW)

        assert gone == 3
        assert {row.address for row in session.scalars(select(ProbeSource))} == {
            "203.0.113.2",
            "203.0.113.3",
            "203.0.113.6",
            "203.0.113.7",
        }

    def test_finds_what_is_learned_of_some_addresses(self, session: Session) -> None:
        session.add(incident())
        session.commit()
        learning.learn(session, NOW)

        assert set(learning.sources_for(session, ["203.0.113.9", "1.1.1.1"])) == {"203.0.113.9"}
        assert learning.sources_for(session, []) == {}


class TestRefresh:
    def scanner(self, session: Session, **changes: Any) -> Incident:
        scanner = incident(ports=list(range(20, 40)), **changes)
        session.add(scanner)
        session.commit()
        learning.learn(session, NOW)
        session.commit()
        return scanner

    def test_marks_the_incidents_that_are_only_a_known_scanners_scanning(
        self, session: Session
    ) -> None:
        scanner = self.scanner(session)
        other = incident("203.0.113.50")
        session.add_all([other, incident(status="resolved", seen=NOW - timedelta(hours=1))])
        session.commit()
        learning.learn(session, NOW)

        marked = learning.refresh(session, [])
        session.commit()
        session.expire_all()

        # The one that is resolved is left alone until its address changes status.
        assert marked == 1
        flags = {row.id: (row.scanner, row.status) for row in session.scalars(select(Incident))}
        assert flags[scanner.id] == (True, "open")
        assert flags[other.id] == (False, "open")
        assert sorted(flags.values()) == [(False, "open"), (False, "resolved"), (True, "open")]

    def test_does_not_change_when_an_incident_was_last_updated(self, session: Session) -> None:
        scanner = self.scanner(session)

        learning.refresh(session, [])
        session.commit()
        session.refresh(scanner)

        assert scanner.scanner is True
        assert scanner.updated_at == NOW - timedelta(hours=2)

    def test_marks_handled_incidents_too_when_an_address_changes_status(
        self, session: Session
    ) -> None:
        scanner = self.scanner(session, status="resolved")

        assert learning.refresh(session, []) == 0
        assert learning.refresh(session, ["203.0.113.9"]) == 1
        session.commit()
        session.refresh(scanner)

        assert scanner.scanner is True

    def test_takes_the_mark_back_when_the_address_turns(self, session: Session) -> None:
        scanner = self.scanner(session)
        learning.refresh(session, [])
        session.add(incident(stages=["recon", "access"], seen=NOW))
        session.commit()
        learned(session).learned_at = NOW - timedelta(days=1)
        session.commit()

        changed = learning.pass_once(session, NOW + timedelta(minutes=1))
        session.commit()
        session.refresh(scanner)

        assert changed >= 1
        assert learned(session).status == learning.TURNED
        assert scanner.scanner is False

    @pytest.mark.parametrize(
        "changes",
        [
            {"severity": 4},
            {"activities": ["scan", "brute_force"]},
            {"stages": ["recon", "access"]},
            {"verdict": "threat"},
            {"activities": []},
        ],
    )
    def test_never_marks_an_incident_that_is_more_than_scanning(
        self, session: Session, changes: dict[str, Any]
    ) -> None:
        self.scanner(session)
        more = incident(**changes)
        session.add(more)
        session.commit()
        learned(session).status = learning.SCANNER
        session.commit()

        learning.refresh(session, [])
        session.commit()

        assert session.get(Incident, more.id).scanner is False  # type: ignore[union-attr]

    def test_marks_nothing_of_an_address_that_is_only_being_watched(self, session: Session) -> None:
        session.add(incident())
        session.commit()
        learning.learn(session, NOW)

        assert learning.refresh(session, []) == 0

    def test_does_it_all_in_a_pass(self, session: Session) -> None:
        self.scanner(session)

        assert learning.pass_once(session, NOW + timedelta(minutes=1)) == 1
        session.add(incident("203.0.113.60", ports=list(range(20, 40))))
        session.commit()

        assert learning.pass_once(session, NOW + timedelta(minutes=2)) == 1
        assert learning.pass_once(session, NOW + timedelta(minutes=3)) == 0
