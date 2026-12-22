"""What an incident says of its address: a known scanner's scanning, an address that scanned and
then went on to more, or an attack, and the search that finds them."""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from tests.test_probes_learning import incident, source

BASE = "/api/incidents"
SCANNER = "45.33.32.156"
TURNED = "45.33.40.1"
STRANGER = "45.33.50.1"


def listed(client: TestClient, **params: Any) -> dict[str, dict[str, Any]]:
    response = client.get(BASE, params=params)
    assert response.status_code == 200
    return {item["subject"]: item for item in response.json()["items"]}


def keep(session: Session) -> None:
    session.add_all(
        [
            source(SCANNER, "scanner", scans=5, days=3, ports=40, reason="A scanner."),
            source(TURNED, "turned", scans=2, days=2, others=1, escalations=1),
            incident(SCANNER, scanner=True),
            incident(TURNED, stages=["recon", "access"], confidence=40),
            incident("45.33.51.1", verdict="threat", confidence=100),
            incident(STRANGER),
        ]
    )
    session.commit()


class TestWhatItSaysOfTheAddress:
    def test_a_known_scanners_scanning_says_so_and_what_was_learned(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        found = listed(client)[SCANNER]

        assert found["nature"] == "scanner"
        assert found["lane"] == "background"
        assert found["probe"]["status"] == "scanner"
        assert (found["probe"]["scans"], found["probe"]["days"]) == (5, 3)
        assert found["probe"]["reason"] == "A scanner."

    def test_an_address_that_scanned_and_then_went_on_to_more_is_said_to_have_turned(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        found = listed(client)[TURNED]

        assert found["nature"] == "turned"
        assert found["lane"] == "threat"
        assert found["probe"]["escalations"] == 1

    def test_an_incident_that_is_more_than_scanning_is_an_attack(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        found = listed(client)["45.33.51.1"]

        assert found["nature"] == "attack"
        assert found["probe"] is None

    def test_an_address_nothing_is_known_of_says_nothing(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        found = listed(client)[STRANGER]

        assert found["nature"] is None
        assert found["probe"] is None

    def test_an_address_that_only_knocked_says_so(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        session.add(incident(STRANGER, knocking=True, confidence=90))
        session.commit()

        found = listed(client)[STRANGER]

        assert found["nature"] == "knocking"
        assert found["lane"] == "background"

    def test_a_known_scanner_that_only_knocked_is_still_said_to_be_a_scanner(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        session.add_all(
            [
                source(SCANNER, "scanner", scans=5, days=3, ports=40, reason="A scanner."),
                incident(SCANNER, scanner=True, knocking=True),
            ]
        )
        session.commit()
        [number] = [i["id"] for i in listed(client).values()]

        detail = client.get(f"{BASE}/{number}").json()

        assert detail["nature"] == "scanner"
        assert "learned only ever scans the internet" in detail["why"][0]

    def test_one_incident_says_it_in_full(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)
        [number] = [i["id"] for i in listed(client).values() if i["subject"] == SCANNER]

        detail = client.get(f"{BASE}/{number}").json()

        assert detail["nature"] == "scanner"
        assert detail["probe"]["address"] == SCANNER
        assert "learned only ever scans the internet" in detail["why"][0]


class TestTheSearch:
    def test_it_finds_what_is_only_a_known_scanners_scanning(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        keep(session)

        yes = listed(client, q="scanner:yes")
        no = listed(client, q="probe:no")

        assert set(yes) == {SCANNER}
        assert set(no) == {TURNED, "45.33.51.1", STRANGER}
        assert client.get(BASE, params={"q": "scanner:yes"}).json()["terms"][0]["label"] == (
            "Only a known scanner's scanning: yes"
        )
