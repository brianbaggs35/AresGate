import base64
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Any, ClassVar

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.ai import clearing
from app.ai.clearing_settings import Policy
from app.api import asking
from app.api import incidents as incidents_api
from app.assets import profile
from app.audit import Action, Outcome
from app.config import Settings
from app.events.event import Severity
from app.incidents import engine as correlation
from app.incidents import episode, names, queries, search
from app.intel import greynoise, otx, overrides, subjects, virustotal
from app.intel import store as intel_store
from app.models import (
    AiTriage,
    AuditEvent,
    Device,
    DeviceAddress,
    Incident,
    IntegrationConnection,
    User,
)
from app.nvd import lookup as nvd_lookup
from app.nvd import store as nvd_store
from app.threats import settings as threat_settings
from app.threats.settings import Tuning
from e2e import factories
from e2e.factories import AssetSpec, Listed
from tests.helpers import OTHER_ORIGIN, new_event
from tests.nvd_support import NOW as NVD_NOW
from tests.nvd_support import kept
from tests.test_incidents_engine import (
    ATTACKER,
    DEVICE,
    NEIGHBOUR,
    NOW,
    OTHER_ATTACKER,
    alert,
    run,
    say,
    scan,
    store,
)
from tests.test_incidents_response import SCENARIO, decision, stopped, turned_away
from tests.test_threats_overview import kind

BASE = "/api/incidents"
MINUTE = timedelta(minutes=1)


def headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token}


def listed(client: TestClient, **params: Any) -> list[dict[str, Any]]:
    response = client.get(BASE, params=params)
    assert response.status_code == 200
    return response.json()["items"]  # type: ignore[no-any-return]


def make(session: Session, settings: Settings) -> None:
    """An attack from one address that two programs saw and one banned, and a quiet scan from
    another that only one program noticed, a little later."""
    store(
        session,
        settings,
        alert(NOW, n=1, severity=Severity.HIGH, signature="Brute force on ssh"),
        alert(NOW + MINUTE, n=2, source="opnsense", connection="api", signature="ET SCAN"),
        new_event(
            source="crowdsec",
            connection="lapi",
            kind="decision",
            severity=Severity.LOW,
            occurred_at=NOW + 2 * MINUTE,
            identity=("ban-1",),
            summary="Ban for ssh-bruteforce",
            src_address=ATTACKER,
        ),
        alert(NOW + 10 * MINUTE, n=3, src_address=OTHER_ATTACKER, severity=Severity.LOW),
    )
    run(session)


def test_it_is_only_for_someone_signed_in(client: TestClient, account: User) -> None:
    assert client.get(BASE).status_code == 401
    assert client.get(f"{BASE}/1").status_code == 401
    assert client.patch(f"{BASE}/1", json={"status": "resolved"}).status_code == 401


class TestListing:
    def test_an_install_with_no_incidents_has_an_empty_list(
        self, client: TestClient, csrf_token: str
    ) -> None:
        response = client.get(BASE)

        assert response.status_code == 200
        assert response.json() == {
            "total": 0,
            "items": [],
            "families": [],
            "terms": [],
            "facets": {
                "severity": {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0},
                "sources": [],
            },
            "counts": {"open": 0, "investigating": 0, "resolved": 0, "dismissed": 0},
            "quieted": 0,
        }

    def test_the_ones_going_most_recently_come_first(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        response = client.get(BASE)

        body = response.json()
        assert body["total"] == 2
        assert body["counts"] == {"open": 2, "investigating": 0, "resolved": 0, "dismissed": 0}
        quiet, attack = body["items"]
        assert quiet["subject"] == OTHER_ATTACKER
        assert attack["subject"] == ATTACKER

    def test_the_most_serious_can_come_first(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        assert [item["subject"] for item in listed(client, order="priority")] == [
            ATTACKER,
            OTHER_ATTACKER,
        ]
        assert [item["subject"] for item in listed(client, order="recent")] == [
            OTHER_ATTACKER,
            ATTACKER,
        ]

    def test_the_most_likely_to_be_real_can_come_first(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)
        for found in session.scalars(select(Incident)):
            found.verdict = "threat" if found.subject == OTHER_ATTACKER else None
        session.commit()

        assert [item["subject"] for item in listed(client, order="likely")] == [
            OTHER_ATTACKER,
            ATTACKER,
        ]

    def test_each_says_what_it_is(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        attack = next(i for i in listed(client) if i["subject"] == ATTACKER)

        assert attack["title"] == f"Brute force on ssh ({ATTACKER})"
        assert attack["severity"] == "high"
        # The strongest signal 40, two more programs 30, the ban 20.
        assert attack["confidence"] == 90
        assert attack["confidence_level"] == "high"
        assert attack["status"] == "open"
        assert attack["signal_count"] == 2
        assert attack["sources"] == [
            {"key": "crowdsec", "name": "CrowdSec"},
            {"key": "opnsense", "name": "OPNsense"},
            {"key": "wazuh", "name": "Wazuh"},
        ]
        assert attack["addresses"] == [ATTACKER, DEVICE]
        assert attack["banned"] is True
        assert attack["first_seen_at"].startswith("2026-10-26T06:00:00")
        assert attack["last_seen_at"].startswith("2026-10-26T06:02:00")
        assert attack["status_changed_at"] is None
        assert attack["activities"] == ["brute_force"]
        assert (attack["waves"], attack["port_count"], attack["neighbours"]) == (1, 0, 0)
        assert attack["ports_capped"] is False

    def test_a_list_hasnt_the_timeline(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        assert "signals" not in listed(client)[0]
        assert "reasons" not in listed(client)[0]

    @pytest.mark.parametrize(
        ("params", "subjects"),
        [
            ({"min_severity": "high"}, [ATTACKER]),
            ({"min_severity": "info"}, [OTHER_ATTACKER, ATTACKER]),
            ({"min_confidence": 50}, [ATTACKER]),
            ({"min_confidence": 91}, []),
            ({"address": ATTACKER}, [ATTACKER]),
            ({"address": DEVICE}, [OTHER_ATTACKER, ATTACKER]),
            ({"address": "10.9.9.9"}, []),
            ({"since": "2026-10-26T06:05:00Z"}, [OTHER_ATTACKER]),
            ({"limit": 1}, [OTHER_ATTACKER]),
            ({"limit": 1, "offset": 1}, [ATTACKER]),
            ({"offset": 2}, []),
        ],
        ids=[
            "serious",
            "anything",
            "sure",
            "surer than any",
            "an attacker",
            "a device",
            "an address in none",
            "recent",
            "first page",
            "second page",
            "past the end",
        ],
    )
    def test_it_can_be_narrowed(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        params: dict[str, Any],
        subjects: list[str],
    ) -> None:
        make(session, settings)

        assert [item["subject"] for item in listed(client, **params)] == subjects

    def test_the_total_counts_what_matched_not_the_page(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        body = client.get(BASE, params={"limit": 1}).json()

        assert (body["total"], len(body["items"])) == (2, 1)

    def test_it_can_be_narrowed_by_status(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)
        attack = session.scalars(select(Incident).where(Incident.subject == ATTACKER)).one()
        attack.status = "investigating"
        session.commit()

        def subjects(**params: Any) -> list[str]:
            return [item["subject"] for item in listed(client, **params)]

        assert subjects(status="investigating") == [ATTACKER]
        assert subjects(status="open") == [OTHER_ATTACKER]
        assert subjects(status=["open", "investigating"]) == [OTHER_ATTACKER, ATTACKER]
        assert subjects(status="resolved") == []
        counts = client.get(BASE, params={"status": "resolved"}).json()["counts"]
        assert counts["open"] == 1
        assert counts["investigating"] == 1

    @pytest.mark.parametrize(
        "params",
        [
            {"status": "ignored"},
            {"min_severity": "scary"},
            {"min_confidence": 101},
            {"min_confidence": -1},
            {"address": "not-an-address"},
            {"since": "yesterday"},
            {"limit": 0},
            {"limit": 201},
            {"offset": -1},
            {"order": "random"},
        ],
    )
    def test_nonsense_is_refused(
        self, client: TestClient, csrf_token: str, params: dict[str, Any]
    ) -> None:
        assert client.get(BASE, params=params).status_code == 422


class TestSearching:
    def found(self, client: TestClient, q: str, **params: Any) -> list[str]:
        return [item["subject"] for item in listed(client, q=q, **params)]

    def test_a_search_in_words_narrows_the_list(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        assert self.found(client, "severity>=high") == [ATTACKER]
        assert self.found(client, "source:crowdsec") == [ATTACKER]
        assert self.found(client, f"-address:{ATTACKER}") == [OTHER_ATTACKER]
        assert self.found(client, "") == [OTHER_ATTACKER, ATTACKER]

    def test_it_is_as_well_as_the_rest_of_what_was_asked_for(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        assert self.found(client, "source:wazuh", status="resolved") == []
        assert self.found(client, "source:wazuh", min_severity="high") == [ATTACKER]
        body = client.get(BASE, params={"q": "source:wazuh", "limit": 1}).json()
        assert (body["total"], len(body["items"])) == (2, 1)

    def test_it_says_how_each_term_was_understood_and_where_it_was(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        body = client.get(BASE, params={"q": "ssh  -source:wazuh"}).json()

        assert body["terms"] == [
            {"field": None, "label": "Contains: ssh", "negated": False, "start": 0, "end": 3},
            {
                "field": "source",
                "label": "Not source: Wazuh",
                "negated": True,
                "start": 5,
                "end": 18,
            },
        ]
        assert client.get(BASE).json()["terms"] == []

    def test_it_says_how_the_incidents_found_are_spread(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        everything = client.get(BASE).json()["facets"]
        assert everything["severity"] == {
            "info": 0,
            "low": 1,
            "medium": 0,
            "high": 1,
            "critical": 0,
        }
        assert everything["sources"] == [
            {"key": "wazuh", "name": "Wazuh", "count": 2},
            {"key": "crowdsec", "name": "CrowdSec", "count": 1},
            {"key": "opnsense", "name": "OPNsense", "count": 1},
        ]
        narrowed = client.get(BASE, params={"q": "severity>=high"}).json()["facets"]
        assert narrowed["severity"]["low"] == 0
        assert [source["key"] for source in narrowed["sources"]] == [
            "crowdsec",
            "opnsense",
            "wazuh",
        ]
        nothing = client.get(BASE, params={"q": "zzz"}).json()["facets"]
        assert nothing["sources"] == []

    def test_the_facets_are_of_all_that_were_found_not_of_the_page(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        body = client.get(BASE, params={"limit": 1}).json()

        assert sum(body["facets"]["severity"].values()) == 2

    def test_a_search_that_cannot_be_understood_says_why(
        self, client: TestClient, csrf_token: str
    ) -> None:
        response = client.get(BASE, params={"q": "sevrity:high"})

        assert response.status_code == 422
        assert 'Did you mean "severity"?' in response.json()["detail"]

    def test_times_are_where_the_person_is(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        # The first incident began at 06:00 UTC. 06:05 in Halifax is 09:05 UTC, so it began before
        # that, and 06:05 where it is 14 hours ahead was the evening before.
        halifax = {"tz": "America/Halifax"}
        labels = [
            term["label"]
            for term in client.get(BASE, params={"q": "before:2026-10-26T06:05", **halifax}).json()[
                "terms"
            ]
        ]
        assert labels == ["Began before: 2026-10-26 06:05"]
        assert self.found(client, "before:2026-10-26T06:05", **halifax) == [
            OTHER_ATTACKER,
            ATTACKER,
        ]
        assert self.found(client, "before:2026-10-26T06:05", tz="Etc/GMT-14") == []

    def test_a_time_zone_that_is_not_one_is_refused(
        self, client: TestClient, csrf_token: str
    ) -> None:
        for zone in ("Nowhere/Atlantis", "../etc/passwd", "Europe", "/etc/localtime"):
            response = client.get(BASE, params={"q": "since:today", "tz": zone})
            assert response.status_code == 422
            assert response.json()["detail"] == "That isn't a time zone."

    def test_the_database_is_told_to_stop_a_search_that_takes_too_long(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        make(session, settings)
        # A search the language can't say: it holds the database up for a second.
        slow = func.pg_sleep(1).is_not(None)

        def parse(text: str, context: search.Context) -> search.Search:
            return search.Search((search.Term(None, False, "Slow", 0, 1, slow),))

        monkeypatch.setattr(search, "parse", parse)
        monkeypatch.setattr(asking, "SEARCH_TIMEOUT_MS", 50)

        response = client.get(BASE, params={"q": "x"})

        assert response.status_code == 422
        assert response.json()["detail"] == (
            "That search took too long. Narrow it, for example with since:7d."
        )

    def test_a_search_with_nothing_in_it_is_not_timed(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        make(session, settings)
        monkeypatch.setattr(asking, "SEARCH_TIMEOUT_MS", 1)

        assert len(listed(client)) == 2

    def test_a_failure_of_the_database_that_is_not_a_timeout_is_not_hidden(
        self,
        client: TestClient,
        csrf_token: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fail(*args: Any, **kwargs: Any) -> Any:
            raise OperationalError("select", {}, Exception("the database is gone"))

        monkeypatch.setattr(queries, "search", fail)

        with pytest.raises(OperationalError):
            client.get(BASE)


class TestVerdicts:
    def calm(self, session: Session, settings: Settings) -> int:
        """The quiet scan is called fine. Returns the id of the rule."""
        make(session, settings)
        rule = say(session, "not_suspicious", address=OTHER_ATTACKER)
        correlation.reapply(session)
        session.commit()
        return rule.id

    def test_an_incident_says_what_the_owner_said_of_it(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.calm(session, settings)

        quiet, attack = listed(client)

        assert (quiet["verdict"], quiet["verdict_counts"]) == (
            "not_suspicious",
            {"not_suspicious": 1},
        )
        assert (quiet["confidence"], quiet["signal_count"]) == (0, 1)
        assert (attack["verdict"], attack["verdict_counts"]) == (None, {})

    def test_a_signal_says_which_rule_said_it(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        rule_id = self.calm(session, settings)
        quiet = session.scalars(select(Incident).where(Incident.subject == OTHER_ATTACKER)).one()

        detail = client.get(f"{BASE}/{quiet.id}").json()

        assert [(s["verdict"], s["verdict_rule_id"]) for s in detail["signals"]] == [
            ("not_suspicious", rule_id)
        ]
        assert [reason["rule"] for reason in detail["reasons"]] == ["muted"]

    @pytest.mark.parametrize(
        ("verdicts", "subjects"),
        [
            (["none"], [ATTACKER]),
            (["not_suspicious"], [OTHER_ATTACKER]),
            (["not_suspicious", "none"], [OTHER_ATTACKER, ATTACKER]),
            (["threat"], []),
            (["threat", "low_priority"], []),
        ],
        ids=["without one", "called fine", "either", "a threat", "other verdicts"],
    )
    def test_they_can_be_narrowed_by_what_was_said(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        verdicts: list[str],
        subjects: list[str],
    ) -> None:
        self.calm(session, settings)

        found = listed(client, verdict=verdicts)

        assert [incident["subject"] for incident in found] == subjects

    def test_nonsense_is_refused(self, client: TestClient, csrf_token: str) -> None:
        assert client.get(BASE, params={"verdict": "maybe"}).status_code == 422

    def test_a_search_for_anything_else_says_how_many_it_left_out(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.calm(session, settings)

        asked = client.get(BASE, params={"verdict": ["none", "threat"]}).json()
        everything = client.get(BASE).json()

        assert [item["subject"] for item in asked["items"]] == [ATTACKER]
        assert (asked["total"], asked["quieted"]) == (1, 1)
        assert (everything["total"], everything["quieted"]) == (2, 1)

    def test_what_it_left_out_is_only_of_the_search(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.calm(session, settings)

        elsewhere = client.get(BASE, params={"address": ATTACKER, "verdict": "none"}).json()
        resolved = client.get(BASE, params={"status": "resolved", "verdict": "none"}).json()

        assert elsewhere["quieted"] == 0
        assert resolved["quieted"] == 0

    def test_the_counts_follow_the_verdicts_asked_about(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.calm(session, settings)

        hiding = client.get(BASE, params={"verdict": ["none", "threat"]}).json()["counts"]
        showing = client.get(BASE).json()["counts"]

        assert hiding == {"open": 1, "investigating": 0, "resolved": 0, "dismissed": 0}
        assert showing == {"open": 2, "investigating": 0, "resolved": 0, "dismissed": 0}


class TestOne:
    def test_it_shows_why_it_is_as_sure_as_it_is(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)
        incident = session.scalars(select(Incident).where(Incident.subject == ATTACKER)).one()

        response = client.get(f"{BASE}/{incident.id}")

        assert response.status_code == 200
        body = response.json()
        assert body["id"] == incident.id
        assert body["confidence"] == 90
        assert [(r["rule"], r["points"]) for r in body["reasons"]] == [
            ("strongest", 40),
            ("corroborated", 30),
            ("banned", 20),
        ]
        assert sum(reason["points"] for reason in body["reasons"]) == body["confidence"]
        assert body["reasons"][1]["text"] == "3 programs saw it: CrowdSec, OPNsense and Wazuh."

    def test_it_says_what_made_it_one_incident(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(
            session,
            settings,
            scan(NOW, n=1, dst_port=22),
            scan(NOW + MINUTE, n=2, src_address=NEIGHBOUR, dst_port=80),
            scan(NOW + 40 * MINUTE, n=3, src_address=NEIGHBOUR, dst_port=22),
        )
        run(session)
        incident = session.scalars(select(Incident)).one()

        listing = listed(client)[0]
        body = client.get(f"{BASE}/{incident.id}").json()

        assert listing["title"] == "ET SCAN Potential SSH Scan (93.184.216.0/24)"
        assert (listing["waves"], listing["port_count"], listing["neighbours"]) == (2, 2, 1)
        assert listing["activities"] == ["scan"]
        assert body["ports"] == [22, 80]
        assert body["grouping"] == [
            (
                "Signals from 2 addresses of 93.184.216.0/24 doing the same thing are grouped: "
                "a bot spread over a block is one actor."
            ),
            (
                "Each scanning signal came less than 4 hours after the one before it. "
                "A longer quiet, or more than 24 hours in all, starts another incident."
            ),
            (
                "It came in 2 waves: 3 signals in bursts with at least 15 minutes of quiet "
                "between them."
            ),
            "It touched 2 ports.",
        ]

    def test_an_incident_from_before_it_was_worked_out_is_one_wave(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)
        incident = session.scalars(select(Incident).where(Incident.subject == ATTACKER)).one()
        incident.waves = 0
        session.commit()

        body = client.get(f"{BASE}/{incident.id}").json()

        assert body["waves"] == 1

    def test_it_says_when_it_has_as_many_ports_as_it_keeps(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(episode, "MAX_PORTS", 2)
        store(
            session,
            settings,
            scan(NOW, n=1, dst_port=22),
            scan(NOW + MINUTE, n=2, dst_port=80),
            scan(NOW + 2 * MINUTE, n=3, dst_port=443),
        )
        run(session)

        listing = listed(client)[0]

        assert (listing["port_count"], listing["ports_capped"]) == (2, True)

    def test_it_has_a_timeline_oldest_first(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)
        incident = session.scalars(select(Incident).where(Incident.subject == ATTACKER)).one()

        body = client.get(f"{BASE}/{incident.id}").json()

        assert [(s["source_name"], s["kind"], s["severity"]) for s in body["signals"]] == [
            ("Wazuh", "alert", "high"),
            ("OPNsense", "alert", "medium"),
            ("CrowdSec", "decision", "low"),
        ]
        first = body["signals"][0]
        assert first["summary"] == "sshd: authentication failed"
        assert first["signature"] == "Brute force on ssh"
        assert (first["src_address"], first["dst_address"]) == (ATTACKER, DEVICE)
        assert (first["src_port"], first["dst_port"], first["protocol"]) == (None, None, None)
        assert body["signals"][2]["dst_address"] is None

    def test_it_names_the_devices_in_it(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)
        incident = session.scalars(select(Incident).where(Incident.subject == ATTACKER)).one()
        phone = Device(
            mac="aa:bb:cc:00:00:01",
            hostname="phone",
            vendor="Acme",
            first_seen_at=NOW,
            last_seen_at=NOW,
        )
        old = Device(mac="aa:bb:cc:00:00:02", first_seen_at=NOW, last_seen_at=NOW)
        session.add_all([phone, old])
        session.flush()
        # The address passed from one device to another: the one seen with it last has it.
        session.add_all(
            [
                DeviceAddress(
                    device_id=old.id,
                    address=ip_address(DEVICE),
                    first_seen_at=NOW,
                    last_seen_at=NOW - timedelta(days=2),
                ),
                DeviceAddress(
                    device_id=phone.id,
                    address=ip_address(DEVICE),
                    first_seen_at=NOW,
                    last_seen_at=NOW,
                ),
            ]
        )
        session.commit()

        body = client.get(f"{BASE}/{incident.id}").json()

        assert body["devices"] == [
            {
                "id": phone.id,
                "address": DEVICE,
                "mac": "aa:bb:cc:00:00:01",
                "hostname": "phone",
                "vendor": "Acme",
            }
        ]

    def test_no_device_is_not_a_problem(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)
        incident = session.scalars(select(Incident)).first()
        assert incident is not None

        assert client.get(f"{BASE}/{incident.id}").json()["devices"] == []

    def test_it_counts_the_blocks_around_it(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        def block(n: int, at: datetime, address: str = ATTACKER, **changes: Any) -> Any:
            return new_event(
                **{
                    "source": "opnsense",
                    "connection": "api",
                    "kind": "firewall",
                    "severity": Severity.LOW,
                    "occurred_at": at,
                    "identity": (f"block-{n}",),
                    "summary": "Blocked",
                    "src_address": address,
                    **changes,
                }
            )

        make(session, settings)
        store(
            session,
            settings,
            block(1, NOW - correlation.GAP),
            block(2, NOW - 30 * MINUTE),
            block(3, NOW + 3 * MINUTE),
            block(4, NOW + 2 * MINUTE + 59 * MINUTE),
            block(5, NOW + 3 * MINUTE, address=OTHER_ATTACKER),
            block(6, NOW + 3 * MINUTE, severity=Severity.INFO),
        )
        incident = session.scalars(select(Incident).where(Incident.subject == ATTACKER)).one()

        body = client.get(f"{BASE}/{incident.id}").json()

        # One just before, one during and one just after, but not the one hours before, nor
        # another address's, nor one of no importance. They are no part of the incident itself.
        assert body["blocked"] == 3
        assert body["signal_count"] == 2

    def test_an_incident_about_a_rule_has_no_blocks_to_count(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(src_address=None, dst_address=None))
        run(session)
        incident = session.scalars(select(Incident)).one()

        body = client.get(f"{BASE}/{incident.id}").json()

        assert body["subject"].startswith("rule:")
        assert body["blocked"] is None
        assert body["addresses"] == []

    def test_a_very_long_one_lists_only_so_many_signals(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(correlation, "MAX_SIGNALS", 2)
        store(session, settings, *(alert(NOW + n * MINUTE, n=n) for n in range(4)))
        run(session)
        incident = session.scalars(select(Incident)).one()

        body = client.get(f"{BASE}/{incident.id}").json()

        assert body["signal_count"] == 4
        assert len(body["signals"]) == 2

    @pytest.mark.parametrize("incident_id", ["999999", "9223372036854775807"])
    def test_there_is_no_such_incident(
        self, client: TestClient, csrf_token: str, incident_id: str
    ) -> None:
        assert client.get(f"{BASE}/{incident_id}").status_code == 404

    @pytest.mark.parametrize("incident_id", ["0", "-1", "abc", "9223372036854775808"])
    def test_an_id_that_cannot_be_one_is_refused(
        self, client: TestClient, csrf_token: str, incident_id: str
    ) -> None:
        assert client.get(f"{BASE}/{incident_id}").status_code == 422


class TestWhatWasDoneAboutIt:
    def test_the_list_says_what_was_done_about_each(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        make(session, settings)

        done = {item["subject"]: item["response"] for item in listed(client)}

        assert done[ATTACKER]["state"] == "banned"
        assert done[ATTACKER]["label"] == "Banned"
        assert done[ATTACKER]["bans"] == [
            {
                "address": ATTACKER,
                "kind": "ban",
                "scenario": None,
                "origin": None,
                "seen_at": (NOW + 2 * MINUTE).isoformat().replace("+00:00", "Z"),
                "ends_at": None,
                "simulated": False,
                "in_force": True,
            }
        ]
        assert done[OTHER_ATTACKER]["state"] == "none"
        assert done[OTHER_ATTACKER]["label"] == "No response yet"
        assert done[OTHER_ATTACKER]["bans"] == []

    def test_the_incident_says_how_the_ban_went(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(
            session,
            settings,
            alert(NOW),
            decision(NOW + 2 * MINUTE, duration="4h"),
            turned_away(NOW + 3 * MINUTE, 1),
            turned_away(NOW + 90 * MINUTE, 2),
            stopped(NOW + 3 * MINUTE, 5),
        )
        run(session)
        incident = session.scalars(select(Incident).where(Incident.subject == ATTACKER)).one()

        body = client.get(f"{BASE}/{incident.id}").json()

        # The ban ran out four hours after it was read, which is long ago by now.
        assert body["response"]["state"] == "ban_ended"
        assert body["response"]["bans"][0]["in_force"] is False
        assert body["response"]["bans"][0]["ends_at"] == (
            (NOW + 2 * MINUTE + timedelta(hours=4)).isoformat().replace("+00:00", "Z")
        )
        assert body["response"]["bans"][0]["scenario"] == SCENARIO
        assert body["response"]["bans"][0]["origin"] == "CrowdSec's own detection"
        assert body["response"]["blocked"] == body["blocked"] == 2
        assert body["response"]["blocked_since_ban"] == 2
        assert body["response"]["last_blocked_at"] == (
            (NOW + 90 * MINUTE).isoformat().replace("+00:00", "Z")
        )
        assert body["response"]["dropped"] == 1
        assert body["response"]["unknown"] == [
            "A ban is dated by when AresGate first read it, which may be a little later.",
        ]

    def test_without_a_ban_there_is_no_count_since_one(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(NOW), turned_away(NOW + MINUTE, 1))
        run(session)
        incident = session.scalars(select(Incident)).one()

        body = client.get(f"{BASE}/{incident.id}").json()

        assert body["response"]["state"] == "blocked"
        assert body["response"]["blocked_since_ban"] is None

    def test_an_incident_about_a_rule_has_nothing_to_act_on(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(src_address=None, dst_address=None))
        run(session)
        incident = session.scalars(select(Incident)).one()

        body = client.get(f"{BASE}/{incident.id}").json()

        assert body["response"]["state"] == "no_address"
        assert body["response"]["label"] == "Nothing to block"
        assert body["blocked"] is None


class TestSayingWhatIsBeingDone:
    def one(self, session: Session, settings: Settings) -> Incident:
        store(session, settings, alert())
        run(session)
        return session.scalars(select(Incident)).one()

    def test_it_changes_the_status_and_keeps_a_record(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        incident = self.one(session, settings)

        response = client.patch(
            f"{BASE}/{incident.id}", json={"status": "investigating"}, headers=headers(csrf_token)
        )

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "investigating"
        assert body["status_changed_at"] is not None
        assert len(body["signals"]) == 1
        session.expire_all()
        assert incident.status == "investigating"
        audited = session.scalars(
            select(AuditEvent).where(AuditEvent.action == Action.INCIDENT_STATUS_CHANGED)
        ).one()
        assert audited.outcome == Outcome.SUCCESS
        assert audited.username == "brian"
        assert audited.detail == {"incident": incident.id, "from": "open", "to": "investigating"}

    def test_it_can_be_opened_again(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        incident = self.one(session, settings)

        for status in ("resolved", "open"):
            response = client.patch(
                f"{BASE}/{incident.id}", json={"status": status}, headers=headers(csrf_token)
            )
            assert response.json()["status"] == status

        assert client.get(BASE, params={"status": "open"}).json()["total"] == 1

    def test_saying_what_it_already_is_changes_nothing(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        incident = self.one(session, settings)

        response = client.patch(
            f"{BASE}/{incident.id}", json={"status": "open"}, headers=headers(csrf_token)
        )

        assert response.status_code == 200
        assert response.json()["status_changed_at"] is None
        assert (
            session.scalars(
                select(AuditEvent).where(AuditEvent.action == Action.INCIDENT_STATUS_CHANGED)
            ).all()
            == []
        )

    @pytest.mark.parametrize(
        "body", [{"status": "ignored"}, {}, {"status": "open", "title": "x"}, {"status": None}]
    )
    def test_nonsense_is_refused(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        body: dict[str, Any],
    ) -> None:
        incident = self.one(session, settings)

        response = client.patch(f"{BASE}/{incident.id}", json=body, headers=headers(csrf_token))

        assert response.status_code == 422

    def test_there_is_no_such_incident_to_change(self, client: TestClient, csrf_token: str) -> None:
        response = client.patch(
            f"{BASE}/999999", json={"status": "resolved"}, headers=headers(csrf_token)
        )

        assert response.status_code == 404

    def test_it_only_changes_from_one_of_its_own_pages(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        incident = self.one(session, settings)

        response = client.patch(
            f"{BASE}/{incident.id}",
            json={"status": "resolved"},
            headers={**headers(csrf_token), "Origin": OTHER_ORIGIN},
        )

        assert response.status_code == 403
        session.expire_all()
        assert incident.status == "open"


class TestLanes:
    """Which lane each incident is in, and asking for the incidents of one."""

    def seed(self, session: Session) -> dict[str, Incident]:
        kind(session, 1, "ET EXPLOIT threat", confidence=90)
        kind(session, 2, "ET SCAN suspect", confidence=50)
        kind(session, 1, "ET SCAN unsure", confidence=10)
        kind(session, 1, "ET SCAN quiet", confidence=90, verdict="low_priority")
        return {
            each.top_summary.split(" from ")[0]: each for each in session.scalars(select(Incident))
        }

    def test_each_incident_says_where_it_is_and_what_is_thought_of_it(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        self.seed(session)

        by_words = {item["title"]: item for item in listed(client, limit=10)}
        lanes = sorted(item["lane"] or "none" for item in by_words.values())

        assert lanes == ["background", "none", "suspect", "suspect", "threat"]
        for item in by_words.values():
            assert item["duplicates"] == 0
            assert item["stages"] == []
            assert item["family_id"] is not None
            assert item["call"] is None

    def test_one_lane_can_be_asked_for(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        self.seed(session)

        def subjects(**params: Any) -> int:
            return len(listed(client, limit=10, **params))

        assert subjects(lane="threat") == 1
        assert subjects(lane="suspect") == 2
        assert subjects(lane="background") == 1
        assert subjects(lane=["threat", "suspect"]) == 3
        assert subjects(lane=["threat", "threat"]) == 1

    def test_the_total_and_the_counts_follow_the_lane(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        self.seed(session)

        body = client.get(BASE, params={"lane": "suspect"}).json()

        assert body["total"] == 2
        assert sum(item["count"] for item in body["facets"]["sources"]) == 2

    def test_a_kind_can_be_asked_for(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        found = self.seed(session)
        suspect = found["ET SCAN suspect"]

        assert len(listed(client, family=suspect.family_id)) == 2
        assert listed(client, family=4040) == []

    def test_the_page_names_each_kind_on_it_once_so_a_list_can_be_grouped_by_kind(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        found = self.seed(session)

        body = client.get(BASE).json()

        by_id = {item["id"]: item["label"] for item in body["families"]}
        assert len(body["families"]) == len(by_id)
        suspect = found["ET SCAN suspect"]
        assert suspect.family_id is not None
        assert by_id[suspect.family_id] == "ET SCAN suspect from <address>"
        assert {item["family_id"] for item in body["items"]} <= set(by_id)

    def test_a_lane_it_does_not_know_is_refused(self, client: TestClient, csrf_token: str) -> None:
        assert client.get(BASE, params={"lane": "other"}).status_code == 422

    def test_the_settings_decide_the_lane(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        self.seed(session)
        threat_settings.save(session, Tuning(threat_from=95))
        session.commit()

        assert len(listed(client, lane="threat")) == 0

    def test_an_incident_is_shown_with_why_it_is_where_it_is_and_its_kind(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        found = self.seed(session)
        threat = found["ET EXPLOIT threat"]
        family = threat.family_id

        body = client.get(f"{BASE}/{threat.id}").json()

        assert body["lane"] == "threat"
        assert body["why"] == ["AresGate's rules are 90% sure it is a real attack."]
        assert body["family"]["id"] == family
        assert body["family"]["incidents"] == 1
        assert body["family"]["label"] == "ET EXPLOIT threat from <address>"
        assert body["family"]["owner_call"] is None
        assert body["family"]["review"] == "auto"
        assert body["occurrences"] == []

    def test_an_incident_with_no_family_has_none(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        found = self.seed(session)["ET EXPLOIT threat"]
        found.family_id = None
        session.commit()

        body = client.get(f"{BASE}/{found.id}").json()

        assert body["family"] is None
        assert body["family_id"] is None

    def test_what_an_ai_made_of_it_is_shown_with_whose_word_it_is(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        found = self.seed(session)["ET SCAN unsure"]
        found.ai_class = "probe"
        found.ai_confidence = 91
        found.ai_basis = "family"
        found.stages = ["recon"]
        found.duplicate_count = 3
        session.commit()

        body = client.get(f"{BASE}/{found.id}").json()

        assert body["call"] == {"classification": "probe", "confidence": 91, "basis": "family"}
        assert body["stages"] == ["recon"]
        assert body["duplicates"] == 3

    def test_signals_are_grouped_by_what_they_say(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(
            session,
            settings,
            alert(NOW, n=1, severity=Severity.HIGH, signature="ET SCAN x"),
            alert(NOW + MINUTE, n=2, severity=Severity.HIGH, signature="ET SCAN x"),
            alert(NOW + 2 * MINUTE, n=3, severity=Severity.HIGH, signature="ET SCAN x"),
            alert(
                NOW + 3 * MINUTE, n=4, source="opnsense", connection="api", signature="ET SCAN x"
            ),
        )
        run(session)
        [only] = listed(client)

        body = client.get(f"{BASE}/{only['id']}").json()

        assert len(body["signals"]) == 4
        # What OPNsense reported moments after Wazuh is the same alert: it is not an occurrence of
        # its own but a confirmation of Wazuh's, which happened three times.
        [wazuh] = body["occurrences"]
        assert (wazuh["count"], wazuh["signal"]["source"], wazuh["duplicates"]) == (3, "wazuh", 1)
        assert [
            (each["source"], each["source_name"], each["count"]) for each in wazuh["confirmations"]
        ] == [("opnsense", "OPNsense", 1)]
        assert wazuh["last_at"] > wazuh["signal"]["occurred_at"]


class TestWhatTheProgramsSaid:
    """What each program reported besides the basics, and what the programs between them knew."""

    WAZUH: ClassVar[dict[str, Any]] = {
        "rule": {
            "id": "5760",
            "level": 5,
            "groups": ["sshd"],
            "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute"]},
        },
        "agent": {"name": "web1", "ip": "192.168.1.20"},
        "full_log": "sshd: Failed password",
    }
    SURICATA: ClassVar[dict[str, Any]] = {
        "alert_sid": 2001219,
        "app_proto": "ssh",
        "http": {"hostname": "example.com"},
        "flow": {"pkts_toserver": 14, "pkts_toclient": 9, "bytes_toserver": 2210},
    }

    def detail(self, client: TestClient) -> dict[str, Any]:
        [only] = listed(client)
        return client.get(f"{BASE}/{only['id']}").json()  # type: ignore[no-any-return]

    def test_an_occurrence_says_what_its_program_and_the_programs_that_agreed_said(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(
            session,
            settings,
            alert(NOW, n=1, severity=Severity.HIGH, signature="ET SCAN x", raw=self.WAZUH),
            alert(
                NOW + 5 * timedelta(seconds=10),
                n=2,
                source="opnsense",
                connection="api",
                signature="ET SCAN x",
                raw=self.SURICATA,
            ),
        )
        run(session)

        [occurrence] = self.detail(client)["occurrences"]

        assert occurrence["evidence"]["host"] == "web1 (192.168.1.20)"
        assert occurrence["evidence"]["mitre"] == [
            {"id": "T1110", "tactic": "Credential Access", "technique": "Brute"}
        ]
        assert {"label": "Rule", "value": "5760"} in occurrence["evidence"]["facts"]
        assert occurrence["evidence"]["traffic"] is None
        [confirmation] = occurrence["confirmations"]
        assert confirmation["source_name"] == "OPNsense"
        assert confirmation["evidence"]["app"] == "ssh"
        assert confirmation["evidence"]["traffic"] == {
            "packets_out": 14,
            "packets_in": 9,
            "bytes_out": 2210,
            "bytes_in": None,
        }
        assert confirmation["evidence"]["named"] == [{"kind": "hostname", "value": "example.com"}]

    def test_the_incident_adds_up_what_they_said_once_for_each_alert(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(
            session,
            settings,
            alert(NOW, n=1, severity=Severity.HIGH, signature="ET SCAN x", raw=self.WAZUH),
            alert(
                NOW + MINUTE * 10,
                n=2,
                severity=Severity.HIGH,
                signature="ET SCAN x",
                raw=self.WAZUH,
            ),
            alert(
                NOW + MINUTE * 10 + timedelta(seconds=5),
                n=3,
                source="opnsense",
                connection="api",
                signature="ET SCAN x",
                raw=self.SURICATA,
            ),
        )
        run(session)

        body = self.detail(client)

        insights = body["insights"]
        assert insights["techniques"] == [
            {"id": "T1110", "tactic": "Credential Access", "technique": "Brute", "count": 2}
        ]
        assert insights["hosts"] == [{"value": "web1 (192.168.1.20)", "count": 2}]
        assert insights["apps"] == [{"value": "ssh", "count": 2}]
        assert insights["named"] == [{"kind": "hostname", "value": "example.com", "count": 2}]
        programs = {each["source"]: each for each in insights["programs"]}
        assert programs["wazuh"]["source_name"] == "Wazuh"
        assert programs["wazuh"]["reports"] == 2
        assert "MITRE ATT&CK techniques" in programs["wazuh"]["adds"]
        assert "The application" in programs["opnsense"]["adds"]

    def test_an_incident_whose_programs_said_nothing_more_has_no_insights(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(NOW, n=1, severity=Severity.HIGH))
        run(session)

        body = self.detail(client)

        assert body["insights"] is None
        assert body["occurrences"][0]["evidence"] is None
        assert body["occurrences"][0]["confirmations"] == []

    def test_only_the_busiest_occurrences_carry_what_their_programs_said(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(incidents_api, "EVIDENCE_LIMIT", 2)
        store(
            session,
            settings,
            *(
                alert(
                    NOW + MINUTE * n,
                    n=n,
                    severity=Severity.HIGH if n == 3 else Severity.MEDIUM,
                    signature=f"ET SCAN {n}",
                    raw=self.WAZUH,
                )
                for n in range(1, 5)
            ),
        )
        run(session)

        body = self.detail(client)

        # The most serious, then the earliest of the rest.
        has = [
            (each["signal"]["signature"], each["evidence"] is not None)
            for each in body["occurrences"]
        ]
        assert has == [
            ("ET SCAN 1", True),
            ("ET SCAN 2", False),
            ("ET SCAN 3", True),
            ("ET SCAN 4", False),
        ]
        # What is added up is not cut.
        assert body["insights"]["techniques"][0]["count"] == 4


def keep_noise(
    session: Session,
    address: str,
    *,
    malicious: int = 0,
    harmless: int = 0,
    details: tuple[tuple[str, str], ...] = (),
) -> None:
    """Keeps what GreyNoise said of an address."""
    intel_store.keep(
        session,
        greynoise.PROVIDER,
        subjects.of_address(ip_address(address)),
        greynoise.Reported(
            greynoise.Report(
                malicious=malicious,
                suspicious=0,
                harmless=harmless,
                undetected=0,
                reputation=0,
                analysed_at=NOW,
                details=details,
            )
        ),
        NOW,
    )
    session.commit()


class TestWhatWasSent:
    """Who talked to whom, what over and how much, and what more connecting a program would add."""

    NTOPNG: ClassVar[dict[str, Any]] = {
        "alert_id": {"label": "Low Goodput Ratio"},
        "cli_ip": {"ip": DEVICE, "name": "workstation", "location": "local"},
        "srv_ip": {"ip": ATTACKER, "country": "us", "location": "remote", "blacklisted": "1"},
        "cli_port": {"value": 40000},
        "srv_port": {"label": "domain", "value": 53},
        "proto": {"label": "TCP"},
        "l7_proto": {"l7_label": "DNS"},
        "duration": 61,
        "score": {"value": 10},
        "total_bytes": {"bytes_sent": 399, "bytes_rcvd": 722, "total_packets": 16},
        "info": {"value": "example.com"},
        "description": {"descr": "Low goodput ratio [19.7%]"},
    }

    def detail(self, client: TestClient) -> dict[str, Any]:
        [only] = listed(client)
        return client.get(f"{BASE}/{only['id']}").json()  # type: ignore[no-any-return]

    def flow(self, session: Session, settings: Settings) -> None:
        store(
            session,
            settings,
            alert(
                NOW,
                n=1,
                source="ntopng",
                connection="api",
                severity=Severity.HIGH,
                src_address=DEVICE,
                src_port=40000,
                dst_address=ATTACKER,
                dst_port=53,
                protocol="tcp",
                raw=self.NTOPNG,
            ),
        )
        run(session)

    def test_the_conversation_is_told_with_what_the_program_said_of_the_flow(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)

        body = self.detail(client)

        [conversation] = body["conversations"]["items"]
        assert body["conversations"]["total"] == 1
        assert conversation["client"]["address"] == DEVICE
        assert conversation["client"]["name"] == "workstation"
        assert conversation["client"]["location"] == "local"
        assert conversation["client"]["reputation"] is None
        assert conversation["server"]["address"] == ATTACKER
        assert conversation["server"]["port"] == 53
        assert conversation["server"]["country"] == "US"
        assert conversation["server"]["blacklisted"] is True
        assert conversation["protocol"] == "tcp"
        assert conversation["app"] == "dns"
        assert (conversation["alerts"], conversation["kinds"]) == (1, 1)
        assert conversation["severity"] == "high"
        assert (conversation["bytes_out"], conversation["bytes_in"]) == (399, 722)
        assert conversation["duration"] == 61
        assert conversation["names"] == [{"kind": "dns", "value": "example.com"}]
        assert conversation["programs"] == [{"source": "ntopng", "source_name": "ntopng"}]

    def test_the_flow_the_program_described_is_in_what_it_said_of_the_alert(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)

        [occurrence] = self.detail(client)["occurrences"]

        said = occurrence["evidence"]
        assert said["summary"] == "Low goodput ratio [19.7%]"
        assert said["score"] == 10
        assert said["payload"] is None
        assert said["flow"]["duration"] == 61
        assert said["flow"]["client"]["name"] == "workstation"
        assert said["flow"]["server"]["blacklisted"] is True
        assert said["flow"]["protocol"] == "tcp"

    def test_what_a_program_could_not_say_of_an_end_is_left_out(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        raw = {"alert_id": {"label": "Scan"}, "duration": 3, "cli_ip": {"ip": DEVICE}}
        store(session, settings, alert(NOW, n=1, source="ntopng", connection="api", raw=raw))
        run(session)

        [occurrence] = self.detail(client)["occurrences"]

        assert occurrence["evidence"]["flow"]["server"] is None
        assert occurrence["evidence"]["flow"]["client"]["blacklisted"] is None

    def test_a_conversation_has_what_the_reputation_service_said_of_its_address(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        intel_store.keep(
            session,
            virustotal.PROVIDER,
            subjects.of_address(ip_address(ATTACKER)),
            virustotal.Reported(
                virustotal.Report(
                    malicious=3,
                    suspicious=1,
                    harmless=60,
                    undetected=20,
                    reputation=-12,
                    analysed_at=NOW,
                    country="NL",
                    owner="Example Hosting",
                )
            ),
            NOW,
        )
        session.commit()

        [conversation] = self.detail(client)["conversations"]["items"]

        assert conversation["server"]["reputation"] == {
            "judgement": "malicious",
            "reported": "malicious",
            "malicious": 3,
            "suspicious": 1,
            "engines": 84,
            "owner": "Example Hosting",
            "country": "NL",
            "ruling": None,
            "ruling_note": None,
            "otx": None,
            "greynoise": None,
        }
        # Only the internet is looked up: the device on the network is not.
        assert conversation["client"]["reputation"] is None

    def test_what_the_owner_ruled_of_an_address_stands_over_what_the_service_said(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        intel_store.keep(
            session,
            virustotal.PROVIDER,
            subjects.of_address(ip_address(ATTACKER)),
            virustotal.Reported(
                virustotal.Report(
                    malicious=3,
                    suspicious=0,
                    harmless=60,
                    undetected=20,
                    reputation=-12,
                    analysed_at=NOW,
                    country="NL",
                    owner="Example Hosting",
                )
            ),
            NOW,
        )
        overrides.rule(
            session, subjects.of_address(ip_address(ATTACKER)), "safe", "A friend's server", NOW
        )
        session.commit()

        [conversation] = self.detail(client)["conversations"]["items"]

        reputation = conversation["server"]["reputation"]
        assert (reputation["judgement"], reputation["reported"]) == ("clean", "malicious")
        assert (reputation["ruling"], reputation["ruling_note"]) == ("safe", "A friend's server")
        assert reputation["malicious"] == 3

    def test_an_address_the_owner_ruled_on_has_a_standing_without_any_report(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        overrides.rule(session, subjects.of_address(ip_address(ATTACKER)), "suspicious", None, NOW)
        session.commit()

        [conversation] = self.detail(client)["conversations"]["items"]

        assert conversation["server"]["reputation"] == {
            "judgement": "suspicious",
            "reported": "unknown",
            "malicious": 0,
            "suspicious": 0,
            "engines": 0,
            "owner": None,
            "country": None,
            "ruling": "suspicious",
            "ruling_note": None,
            "otx": None,
            "greynoise": None,
        }

    def test_what_otx_says_of_an_address_is_told_beside_what_virustotal_said(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        intel_store.keep(
            session,
            otx.PROVIDER,
            subjects.of_address(ip_address(ATTACKER)),
            otx.Reported(
                otx.Report(
                    malicious=2,
                    suspicious=1,
                    harmless=0,
                    undetected=0,
                    reputation=0,
                    analysed_at=NOW,
                    details=(
                        ("Pulses", "3"),
                        (otx.MALWARE, "Mirai"),
                        (otx.ADVERSARY, "Group X"),
                    ),
                )
            ),
            NOW,
        )
        session.commit()

        [conversation] = self.detail(client)["conversations"]["items"]

        reputation = conversation["server"]["reputation"]
        assert reputation["otx"] == {
            "judgement": "malicious",
            "pulses": 3,
            "naming": 2,
            "names": "Mirai; Group X",
            "link": f"https://otx.alienvault.com/indicator/ip/{ATTACKER}",
        }
        # VirusTotal has said nothing, which is not the same as OTX's word.
        assert (reputation["reported"], reputation["engines"]) == ("unknown", 0)

    def test_an_address_no_pulse_names_has_nothing_of_otx_to_tell(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        intel_store.keep(
            session,
            otx.PROVIDER,
            subjects.of_address(ip_address(ATTACKER)),
            otx.Reported(
                otx.Report(
                    malicious=0,
                    suspicious=0,
                    harmless=0,
                    undetected=0,
                    reputation=0,
                    analysed_at=NOW,
                )
            ),
            NOW,
        )
        session.commit()

        [conversation] = self.detail(client)["conversations"]["items"]

        assert conversation["server"]["reputation"] is None

    def test_what_greynoise_says_of_a_scanner_is_told_with_a_link_to_read_more(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        keep_noise(
            session,
            ATTACKER,
            malicious=1,
            details=(
                (greynoise.CLASSIFICATION, "malicious"),
                (greynoise.ACTOR, "Group X"),
                (greynoise.TAGS, "Mirai, SSH Bruteforcer"),
            ),
        )

        [conversation] = self.detail(client)["conversations"]["items"]

        reputation = conversation["server"]["reputation"]
        assert reputation["greynoise"] == {
            "judgement": "malicious",
            "classification": "malicious",
            "business": None,
            "actor": "Group X",
            "tags": "Mirai, SSH Bruteforcer",
            "link": f"https://viz.greynoise.io/ip/{ATTACKER}",
        }
        # VirusTotal has said nothing, which is not the same as GreyNoise's word.
        assert (reputation["reported"], reputation["engines"]) == ("unknown", 0)

    def test_a_business_service_links_to_its_own_page_on_greynoise(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        keep_noise(session, ATTACKER, harmless=1, details=((greynoise.BUSINESS, "Cloudflare"),))

        [conversation] = self.detail(client)["conversations"]["items"]

        said = conversation["server"]["reputation"]["greynoise"]
        assert (said["judgement"], said["business"]) == ("clean", "Cloudflare")
        assert said["link"] == f"https://viz.greynoise.io/riot/{ATTACKER}"

    def test_an_address_greynoise_has_not_seen_has_nothing_of_greynoise_to_tell(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        keep_noise(session, ATTACKER)

        [conversation] = self.detail(client)["conversations"]["items"]

        assert conversation["server"]["reputation"] is None

    def test_an_incident_about_a_rule_has_no_conversations(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(NOW, n=1, src_address=None, dst_address=None))
        run(session)

        assert self.detail(client)["conversations"] is None

    def test_it_says_which_programs_would_add_something_if_they_were_connected(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.flow(session, settings)
        session.add(
            IntegrationConnection(
                integration="ntopng",
                connection="api",
                base_url="https://ntopng:3000",
                last_attempt_at=NOW,
            )
        )
        session.commit()

        missing = self.detail(client)["missing"]

        assert [each["source"] for each in missing] == [
            "opnsense",
            "wazuh",
            "crowdsec",
            "virustotal",
            "otx",
            "greynoise",
            "nvd",
            "fingerbank",
        ]
        assert missing[1]["source_name"] == "Wazuh"
        assert "MITRE" in missing[1]["adds"]
        assert [each["source_name"] for each in missing[4:]] == [
            "AlienVault OTX",
            "GreyNoise",
            "NIST NVD",
            "Fingerbank",
        ]


class TestHowItTravelled:
    """Where each program that saw it sits between the internet and the device, what the address is
    called, what the traffic was for, and the first bytes of what was sent."""

    def detail(self, client: TestClient) -> dict[str, Any]:
        [only] = listed(client)
        return client.get(f"{BASE}/{only['id']}").json()  # type: ignore[no-any-return]

    def seen_by_two(self, session: Session, settings: Settings) -> None:
        store(
            session,
            settings,
            alert(NOW, n=1, source="opnsense", connection="api", dst_port=22),
            alert(NOW + MINUTE, n=2, dst_port=22),
        )
        run(session)

    def test_the_programs_that_saw_it_are_on_the_path_between_the_internet_and_the_device(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(names, "resolver", {ATTACKER: "scanner-17.example.net"}.get)
        self.seen_by_two(session, settings)

        path = self.detail(client)["path"]

        assert path["direction"] == "inbound"
        assert [(hop["kind"], hop["subject"]) for hop in path["hops"]] == [
            ("internet", ATTACKER),
            ("firewall", "OPNsense"),
            ("agent", "Wazuh"),
            ("device", DEVICE),
        ]
        assert path["hops"][0]["name"] == "scanner-17.example.net"
        assert path["hops"][1]["alerts"] == 1
        assert path["hops"][1]["source"] == "opnsense"
        assert path["hops"][2]["name"] is None

    def test_the_device_is_called_by_its_name_where_it_has_one(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        device = Device(
            mac="aa:bb:cc:00:00:09", hostname="workstation", first_seen_at=NOW, last_seen_at=NOW
        )
        session.add(device)
        session.flush()
        session.add(
            DeviceAddress(
                device_id=device.id,
                address=ip_address(DEVICE),
                first_seen_at=NOW,
                last_seen_at=NOW,
            )
        )
        self.seen_by_two(session, settings)

        assert self.detail(client)["path"]["hops"][-1]["subject"] == "workstation"

    def test_the_devices_it_went_through_are_named_as_the_assets_page_lists_them(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        factories.assets(
            session,
            NOW,
            [
                AssetSpec(
                    hostname="router",
                    mac="00:11:22:00:00:01",
                    addresses=("192.168.1.1",),
                    listed=(Listed("opnsense", "arp", 1, own=True),),
                ),
                AssetSpec(
                    hostname="workstation",
                    mac="00:11:22:00:00:02",
                    addresses=(DEVICE,),
                    listed=(Listed("opnsense", "arp", 1),),
                ),
            ],
            [],
        )
        profile.save(session, "device-1", "router", "The way out", NOW)
        self.seen_by_two(session, settings)

        through = self.detail(client)["through"]

        assert [(stop["role"], stop["address"]) for stop in through] == [
            ("gateway", "192.168.1.1"),
            ("target", DEVICE),
        ]
        assert through[1]["asset"]["name"] == "workstation"
        assert through[1]["signals"] == 2
        assert through[1]["asset"]["suggested_kind"] == "computer"

    def test_an_address_no_device_has_is_still_named(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.seen_by_two(session, settings)

        [stop] = self.detail(client)["through"]

        assert (stop["role"], stop["address"], stop["asset"]) == ("target", DEVICE, None)

    def test_an_incident_about_a_rule_has_no_path(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(NOW, n=1, src_address=None, dst_address=None))
        run(session)

        assert self.detail(client)["path"] is None

    def test_the_name_of_an_address_is_said_where_the_programs_gave_none(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(names, "resolver", {ATTACKER: "scanner-17.example.net"}.get)
        store(
            session,
            settings,
            alert(NOW, n=1, dst_port=22, protocol="tcp"),
        )
        run(session)

        [conversation] = self.detail(client)["conversations"]["items"]

        assert conversation["client"]["address"] == ATTACKER
        assert conversation["client"]["name"] == "scanner-17.example.net"
        assert conversation["client"]["name_from"] == "dns"
        # An address on the network is never looked up.
        assert conversation["server"]["name_from"] is None
        assert conversation["purpose"] == "Logging in to a computer (SSH)"

    def test_a_name_a_program_gave_is_not_replaced_by_a_lookup(
        self,
        client: TestClient,
        csrf_token: str,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(names, "resolver", {ATTACKER: "looked-up.example.net"}.get)
        store(
            session,
            settings,
            alert(
                NOW,
                n=1,
                source="ntopng",
                connection="api",
                severity=Severity.HIGH,
                src_address=DEVICE,
                dst_address=ATTACKER,
                dst_port=53,
                protocol="tcp",
                raw=TestWhatWasSent.NTOPNG | {"srv_ip": {"ip": ATTACKER, "name": "known.example"}},
            ),
        )
        run(session)

        [conversation] = self.detail(client)["conversations"]["items"]

        assert conversation["server"]["name"] == "known.example"
        assert conversation["server"]["name_from"] == "program"
        assert conversation["client"]["name_from"] == "program"

    def test_the_first_bytes_of_what_was_sent_are_a_dump(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(
            session,
            settings,
            alert(
                NOW,
                n=1,
                source="opnsense",
                connection="api",
                raw={
                    "alert_sid": 1,
                    "payload": base64.b64encode(b"GET /admin HTTP/1.1\r\n").decode(),
                },
            ),
        )
        run(session)

        [occurrence] = self.detail(client)["occurrences"]

        assert occurrence["evidence"]["dump"][0] == {
            "offset": "0000",
            "hex": "47 45 54 20 2f 61 64 6d 69 6e 20 48 54 54 50 2f",
            "text": "GET /admin HTTP/",
        }
        assert len(occurrence["evidence"]["dump"]) == 2


class TestWhatWasSaidOnTheWire:
    TLS: ClassVar[dict[str, Any]] = {
        "alert_sid": 1,
        "tls": {
            "subject": "CN=cam.example.net",
            "issuerdn": "CN=cam.example.net",
            "sni": "cam.example.net",
            "version": "TLSv1.2",
            "notafter": "2035-01-01T00:00:00",
        },
        "http": {
            "hostname": "api.example.net",
            "url": "/login",
            "request_headers": [
                {"name": "Host", "value": "api.example.net"},
                {"name": "Authorization", "value": "Basic c2VjcmV0"},
            ],
        },
        "dns": {"rrname": "cam.example.net", "rrtype": "A", "answers": [{"rdata": "192.0.2.4"}]},
        "ssh": {"client": {"software_version": "OpenSSH_9"}},
        "payload": "R0VUIC8=",
        "payload_printable": "GET /",
    }

    def detail(self, client: TestClient) -> dict[str, Any]:
        [only] = listed(client)
        return client.get(f"{BASE}/{only['id']}").json()  # type: ignore[no-any-return]

    def test_what_the_alerts_read_of_the_connection_is_on_the_incident(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(
            session,
            settings,
            alert(NOW, n=1, source="opnsense", connection="api", raw=self.TLS),
            alert(NOW + MINUTE, n=2, source="opnsense", connection="api", raw=self.TLS),
        )
        run(session)

        sent = self.detail(client)["wire"]

        [certificate] = sent["certificates"]
        assert (certificate["sni"], certificate["version"]) == ("cam.example.net", "TLS 1.2")
        assert (certificate["self_signed"], certificate["expired"]) == (True, False)
        assert certificate["alerts"] == 2
        [request] = sent["requests"]
        assert request["request_headers"] == [
            {"name": "Host", "value": "api.example.net", "hidden": False},
            {"name": "Authorization", "value": "(hidden)", "hidden": True},
        ]
        assert sent["lookups"][0]["answers"] == ["192.0.2.4"]
        assert sent["banners"][0]["client"] == "OpenSSH_9"
        assert sent["payload"] == "GET /"
        assert sent["dump"][0]["offset"] == "0000"
        assert any("self-signed" in note for note in sent["notes"])
        assert "c2VjcmV0" not in str(sent)

    def test_an_incident_with_nothing_on_the_wire_has_no_section(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(NOW, n=1), alert(NOW + MINUTE, n=2))
        run(session)

        assert self.detail(client)["wire"] is None


class TestVulnerabilities:
    """The CVEs an incident's alerts name, with what NVD has said of each."""

    def detail(self, client: TestClient) -> dict[str, Any]:
        [only] = listed(client)
        return client.get(f"{BASE}/{only['id']}").json()  # type: ignore[no-any-return]

    def two_alerts(self, session: Session, settings: Settings, first: str, second: str) -> None:
        store(
            session,
            settings,
            alert(NOW, n=1, summary=first),
            alert(NOW + MINUTE, n=2, summary=second, signature=f"ET EXPLOIT {second}"),
        )
        run(session)

    def test_a_cve_nvd_has_not_been_asked_about_is_pending(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.two_alerts(session, settings, "Attempt on CVE-2021-44228", "Attempt on CVE-2021-44228")

        [named] = self.detail(client)["vulnerabilities"]

        assert named["id"] == "CVE-2021-44228"
        assert named["state"] == "pending"
        assert named["link"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
        assert named["score"] is None
        assert named["weaknesses"] == []
        assert named["exploited"] is False

    def test_what_nvd_said_goes_with_the_cve_and_one_it_has_no_record_of_is_unknown(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.two_alerts(session, settings, "Attempt on CVE-2021-44228", "Also CVE-2019-0708")
        kept(session, "CVE-2021-44228")
        nvd_store.keep(session, "CVE-2019-0708", nvd_lookup.Unknown(), NVD_NOW)
        session.commit()

        found, unknown = self.detail(client)["vulnerabilities"]

        assert (found["id"], found["state"], found["score"], found["severity"]) == (
            "CVE-2021-44228",
            "found",
            10.0,
            "CRITICAL",
        )
        assert found["cvss_version"] == "3.1"
        assert found["exploited"] is True
        assert found["exploited_on"] == "2021-12-10"
        assert found["weaknesses"] == ["CWE-917"]
        assert (unknown["id"], unknown["state"], unknown["score"]) == (
            "CVE-2019-0708",
            "unknown",
            None,
        )

    def test_an_incident_naming_no_cve_has_none(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(NOW, n=1), alert(NOW + MINUTE, n=2))
        run(session)

        assert self.detail(client)["vulnerabilities"] == []


class TestWhatTheDevicesMatter:
    def nas(self, session: Session, importance: str = "critical") -> None:
        device = Device(
            mac="aa:bb:cc:00:00:0a", hostname="vault", first_seen_at=NOW, last_seen_at=NOW
        )
        session.add(device)
        session.flush()
        session.add(
            DeviceAddress(
                device_id=device.id,
                address=ip_address(DEVICE),
                first_seen_at=NOW,
                last_seen_at=NOW,
            )
        )
        profile.save(session, f"device-{device.id}", "nas", None, NOW, importance)
        session.commit()

    def test_an_incident_says_how_much_the_device_it_touched_matters_and_which(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.nas(session)
        store(session, settings, alert(NOW, n=1, severity=Severity.HIGH))
        run(session)

        [item] = listed(client)
        detail = client.get(f"{BASE}/{item['id']}").json()

        assert item["importance"] == "critical"
        assert item["touched"] == {
            "name": "vault",
            "kind": "Storage (NAS)",
            "importance": "critical",
            "text": "It touched vault, a storage (nas) you marked critical.",
        }
        assert detail["touched"] == item["touched"]
        assert detail["why"][-1] == item["touched"]["text"]

    def test_an_incident_that_touched_nothing_that_matters_says_nothing(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(NOW, n=1))
        run(session)

        [item] = listed(client)

        assert (item["importance"], item["touched"]) == ("normal", None)

    def test_among_the_same_severity_the_one_that_matters_comes_first_in_priority_order(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        self.nas(session)
        store(
            session,
            settings,
            alert(NOW, n=1, src_address=OTHER_ATTACKER, dst_address="192.168.1.99"),
            alert(NOW + MINUTE, n=2),
        )
        run(session)

        first, second = listed(client, order="priority")

        assert (first["subject"], second["subject"]) == (ATTACKER, OTHER_ATTACKER)


class TestClearedByTheAi:
    def cleared(self, session: Session, settings: Settings) -> Incident:
        store(session, settings, alert(NOW, n=1, severity=Severity.MEDIUM))
        run(session)
        found = session.scalars(select(Incident)).one()
        reading = AiTriage(
            incident_id=found.id,
            read_at=NOW,
            signals_read=1,
            classification="noise",
            confidence=93,
            headline="A scanner",
            story="It tried a port.",
            verdict="not_suspicious",
            verdict_reason="The owner's own scanner.",
            provider="anthropic",
            model="claude-haiku-5-5",
        )
        clearing.clear(session, found, reading, Tuning(), NOW, Policy(mode="automatic"))
        session.commit()
        return found

    def test_an_incident_the_ai_cleared_says_why_and_how_sure_it_was(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        found = self.cleared(session, settings)

        [item] = listed(client)
        detail = client.get(f"{BASE}/{found.id}").json()

        assert item["verdict"] == "not_suspicious"
        assert item["cleared_by_ai"] == {
            "verdict_id": item["cleared_by_ai"]["verdict_id"],
            "verdict": "not_suspicious",
            "reason": "The owner's own scanner.",
            "confidence": 93,
            "provider": "anthropic",
            "model": "claude-haiku-5-5",
            "at": item["cleared_by_ai"]["at"],
        }
        assert detail["cleared_by_ai"] == item["cleared_by_ai"]

    def test_one_the_owner_called_harmless_says_nothing_of_the_ai(
        self, client: TestClient, csrf_token: str, session: Session, settings: Settings
    ) -> None:
        store(session, settings, alert(NOW, n=1, severity=Severity.MEDIUM))
        run(session)
        client.post(
            "/api/verdicts",
            json={"verdict": "not_suspicious", "address": ATTACKER},
            headers={"X-CSRF-Token": csrf_token},
        )

        [item] = listed(client)

        assert (item["verdict"], item["cleared_by_ai"]) == ("not_suspicious", None)
