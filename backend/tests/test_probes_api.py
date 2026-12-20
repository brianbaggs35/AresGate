"""The addresses AresGate has learned only scan, and what the owner says of them."""

from datetime import timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Action
from app.models import AuditEvent, Incident, ProbeSource, User
from app.probes import learning
from tests.test_probes_learning import NOW, incident, learned, source

BASE = "/api/probes"
SCANNER = "45.33.32.156"
WATCHED = "45.33.32.200"


def headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token}


def keep(session: Session) -> None:
    """A scanner, one that is only being watched, one that turned and one the owner called loud,
    each with the incidents it is behind."""
    session.add_all(
        [
            source(
                SCANNER,
                "scanner",
                scans=5,
                days=3,
                ports=40,
                internet_scanner=True,
                reason="A scanner.",
                last_seen_at=NOW,
            ),
            source(
                WATCHED, "watching", scans=1, days=1, ports=1, last_seen_at=NOW - timedelta(days=1)
            ),
            source(
                "45.33.40.1",
                "turned",
                scans=2,
                days=2,
                ports=3,
                others=1,
                escalations=1,
                escalated_at=NOW,
                last_seen_at=NOW - timedelta(days=2),
            ),
            source("45.33.41.1", "loud", owner_call="loud", last_seen_at=NOW - timedelta(days=3)),
            source("45.33.42.1", "watching", scans=0, last_seen_at=NOW - timedelta(days=4)),
        ]
    )
    session.add(incident(SCANNER, scanner=True))
    session.add(incident(SCANNER, scanner=True, status="resolved"))
    session.commit()


def test_it_is_only_for_someone_signed_in(client: TestClient, account: User) -> None:
    answers = [client.get(BASE), client.put(f"{BASE}/{SCANNER}/call", json={"call": None})]

    assert [answer.status_code for answer in answers] == [401, 401]


class TestTheList:
    def test_a_quiet_install_has_learned_nothing(self, client: TestClient, csrf_token: str) -> None:
        body = client.get(BASE).json()

        assert body == {
            "total": 0,
            "counts": {"watching": 0, "scanner": 0, "turned": 0, "loud": 0},
            "set_aside": 0,
            "items": [],
        }

    def test_it_lists_what_scanned_or_what_the_owner_said_the_latest_first(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        body = client.get(BASE).json()

        assert [item["address"] for item in body["items"]] == [
            SCANNER,
            WATCHED,
            "45.33.40.1",
            "45.33.41.1",
        ]
        assert body["total"] == 4
        assert body["counts"] == {"watching": 1, "scanner": 1, "turned": 1, "loud": 1}
        assert body["set_aside"] == 1
        first = body["items"][0]
        assert first["status"] == "scanner"
        assert (first["scans"], first["days"], first["ports"]) == (5, 3, 40)
        assert first["internet_scanner"] is True
        assert first["ai_probe"] is False
        assert first["owner_call"] is None
        assert first["block"] == "203.0.113.0/24"

    def test_it_can_list_one_status_or_an_address_and_pages(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        turned = client.get(BASE, params={"status": "turned"}).json()
        found = client.get(BASE, params={"q": "45.33.32."}).json()
        paged = client.get(BASE, params={"limit": 1, "offset": 1}).json()

        assert [item["address"] for item in turned["items"]] == ["45.33.40.1"]
        assert turned["total"] == 1
        assert turned["counts"]["scanner"] == 1
        assert [item["address"] for item in found["items"]] == [SCANNER, WATCHED]
        assert [item["address"] for item in paged["items"]] == [WATCHED]
        assert paged["total"] == 4

    def test_what_looks_like_a_pattern_in_a_search_is_read_as_text(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        assert client.get(BASE, params={"q": "45%"}).json()["total"] == 0
        assert client.get(BASE, params={"q": "45._3"}).json()["total"] == 0

    def test_it_says_a_status_it_knows(self, client: TestClient, csrf_token: str) -> None:
        assert client.get(BASE, params={"status": "rude"}).status_code == 422


class TestTheOwnersWord:
    def call(self, client: TestClient, token: str, address: str, call: str | None) -> Any:
        return client.put(f"{BASE}/{address}/call", json={"call": call}, headers=headers(token))

    def test_saying_it_is_a_scanner_makes_it_one_and_its_incidents_follow(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        session.add(incident(WATCHED))
        session.commit()
        learning.learn(session, NOW)
        session.commit()

        response = self.call(client, csrf_token, WATCHED, "scanner")

        assert response.status_code == 200
        body = response.json()
        assert (body["status"], body["owner_call"]) == ("scanner", "scanner")
        session.expire_all()
        assert session.scalars(select(Incident.scanner)).one() is True
        [event] = session.scalars(
            select(AuditEvent).where(AuditEvent.action == Action.PROBES_CALLED.value)
        )
        assert event.detail == {"address": WATCHED, "call": "scanner", "from_call": "none"}

    def test_saying_to_keep_it_loud_takes_the_mark_off_its_incidents(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        response = self.call(client, csrf_token, SCANNER, "loud")

        assert response.json()["status"] == "loud"
        session.expire_all()
        assert not any(session.scalars(select(Incident.scanner)))

    def test_taking_the_word_back_leaves_it_to_what_was_learned(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)
        self.call(client, csrf_token, SCANNER, "scanner")

        body = self.call(client, csrf_token, SCANNER, None).json()

        assert body["owner_call"] is None
        event = session.scalars(
            select(AuditEvent)
            .where(AuditEvent.action == Action.PROBES_CALLED.value)
            .order_by(AuditEvent.id.desc())
        ).first()
        assert event is not None
        assert event.detail == {"address": SCANNER, "call": "none", "from_call": "scanner"}

    def test_the_owner_may_know_an_address_that_was_never_seen(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        body = self.call(client, csrf_token, "198.18.0.1", "loud")

        assert body.status_code == 422
        assert body.json()["detail"] == "That isn't an address on the internet."

        made = self.call(client, csrf_token, "8.8.4.4", "loud").json()

        assert (made["address"], made["status"], made["scans"]) == ("8.8.4.4", "loud", 0)
        assert learned(session, "8.8.4.4").owner_call == "loud"

    def test_there_is_nothing_to_take_back_for_an_address_that_was_never_seen(
        self, client: TestClient, csrf_token: str
    ) -> None:
        response = self.call(client, csrf_token, "8.8.4.4", None)

        assert response.status_code == 404
        assert response.json()["detail"] == "AresGate has learned nothing of that address."

    def test_it_has_to_be_an_address(self, client: TestClient, csrf_token: str) -> None:
        assert self.call(client, csrf_token, "not-an-address", "loud").status_code == 422
        assert self.call(client, csrf_token, "10.0.0.5", "loud").status_code == 422

    def test_it_has_to_be_a_word_it_knows(self, client: TestClient, csrf_token: str) -> None:
        assert self.call(client, csrf_token, SCANNER, "shrug").status_code == 422


def test_rows_it_made_say_what_they_are_in_the_model(session: Session) -> None:
    keep(session)

    assert {row.status for row in session.scalars(select(ProbeSource))} == {
        "watching",
        "scanner",
        "turned",
        "loud",
    }
