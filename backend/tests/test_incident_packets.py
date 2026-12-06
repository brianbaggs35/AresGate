"""The packets of a threat, caught while it is going on, and what is shown of them."""

import asyncio
import logging
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import captures
from app.config import Settings
from app.incidents import packets
from app.integrations import netguard, service
from app.integrations.client import Call, Target
from app.models import Incident, IncidentCapture, IntegrationConnection, utcnow
from e2e.stand_ins import sample_ntopng_capture
from tests.test_intel_lookups import new_session_for
from tests.test_threats_families import incident

ATTACKER = "45.33.1.7"


async def _record(_call: Call) -> None:
    pass  # Keeps nothing: the test needs only that the call was made.


def connect(session: Session, *, capture: str = "yes", interface: int | str = 0) -> None:
    now = utcnow()
    session.add(
        IntegrationConnection(
            integration="ntopng",
            connection="api",
            base_url="http://192.168.1.2:3000",
            tls_mode="system",
            options={"auth": "token", "interface_id": interface, "capture_threats": capture},
            last_attempt_at=now,
            last_success_at=now,
        )
    )
    session.commit()


@pytest.fixture
def connected(session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    def load(
        _db: Session, _settings: Settings, _definition: object, _connection: object, row: object
    ) -> Target:
        assert isinstance(row, IntegrationConnection)
        return Target(
            integration="ntopng",
            connection="api",
            origin=netguard.parse_origin("http://192.168.1.2:3000", allow_http=True),
            tls_mode="system",
            tls_ca_pem=None,
            tls_fingerprint=None,
            options=row.options,
            secrets={"token": "t"},
        )

    monkeypatch.setattr(service, "load_target", load)
    connect(session)


def threat(session: Session, subject: str = ATTACKER, **changes: Any) -> Incident:
    fields: dict[str, Any] = {
        "confidence": 90,
        "severity": 3,
        "last_seen_at": utcnow() - timedelta(minutes=2),
        "status": "open",
    }
    found = incident(session, subject, **(fields | changes))
    session.commit()
    return found


def taking(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Makes ntopng answer with a sample capture. Returns the hosts asked about."""
    asked: list[str] = []

    async def take(*args: Any) -> captures.Capture:
        asked.append(str(args[3]))
        return captures.parse(sample_ntopng_capture(str(args[3])))

    monkeypatch.setattr(captures, "take", take)
    return asked


def go(session: Session, settings: Settings) -> bool:
    return asyncio.run(packets.capture_once(new_session_for(session), settings, _record))


def kept(session: Session) -> list[IncidentCapture]:
    session.expire_all()
    return list(session.scalars(select(IncidentCapture).order_by(IncidentCapture.id)))


def test_the_packets_of_a_threat_going_on_are_captured_and_kept(
    session: Session, settings: Settings, connected: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    found = threat(session)
    asked = taking(monkeypatch)

    assert go(session, settings) is True

    assert asked == [ATTACKER]
    (capture,) = kept(session)
    assert capture.incident_id == found.id
    assert (capture.total, capture.seconds, capture.cut) == (6, packets.SECONDS, False)
    assert capture.protocols[0] == ["TCP", 5]
    assert capture.packets[3]["preview"].startswith("GET / HTTP/1.1")


def test_nothing_is_captured_unless_the_owner_allowed_it(
    session: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    threat(session)
    connect(session, capture="no")
    asked = taking(monkeypatch)

    def load(*_: object) -> Target:
        return Target(
            integration="ntopng",
            connection="api",
            origin=netguard.parse_origin("http://192.168.1.2:3000", allow_http=True),
            tls_mode="system",
            tls_ca_pem=None,
            tls_fingerprint=None,
            options={"capture_threats": "no"},
            secrets={},
        )

    monkeypatch.setattr(service, "load_target", load)

    assert go(session, settings) is False
    assert asked == []


def test_nothing_is_captured_without_a_connection_that_works(
    session: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    threat(session)
    asked = taking(monkeypatch)

    assert go(session, settings) is False

    connect(session)
    row = session.scalars(select(IntegrationConnection)).one()
    row.last_success_at = None
    session.commit()
    assert go(session, settings) is False
    assert asked == []


def test_nothing_is_captured_when_the_connection_is_incomplete(
    session: Session, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    threat(session)
    connect(session)

    def incomplete(*_: object) -> None:
        raise service.Incomplete("The token is missing.")

    monkeypatch.setattr(service, "load_target", incomplete)

    assert go(session, settings) is False


@pytest.mark.parametrize(
    "changes",
    [
        {"confidence": 20},
        {"status": "resolved"},
        {"status": "dismissed"},
        {"last_seen_at": utcnow() - timedelta(hours=2)},
        {"subject": "not an address"},
    ],
    ids=["not likely", "resolved", "dismissed", "over", "no address"],
)
def test_only_a_threat_that_is_going_on_is_captured(
    session: Session,
    settings: Settings,
    connected: None,
    monkeypatch: pytest.MonkeyPatch,
    changes: dict[str, Any],
) -> None:
    threat(session, **({"subject": ATTACKER} | changes))
    asked = taking(monkeypatch)

    assert go(session, settings) is False
    assert asked == []


def test_the_most_likely_threat_is_captured_first_and_each_gets_a_few_at_most(
    session: Session, settings: Settings, connected: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    threat(session, "45.33.1.8", confidence=80)
    likelier = threat(session, "45.33.1.9", confidence=95)
    asked = taking(monkeypatch)

    assert go(session, settings) is True
    assert asked == ["45.33.1.9"]

    # The same threat isn't captured again straight away: the other one is.
    assert go(session, settings) is True
    assert asked == ["45.33.1.9", "45.33.1.8"]
    assert go(session, settings) is False

    # A while later it is, until it has had as many as it may.
    for capture in kept(session):
        capture.taken_at = utcnow() - packets.SPACING - timedelta(minutes=1)
    session.commit()
    assert go(session, settings) is True
    assert asked[-1] == "45.33.1.9"
    for capture in kept(session):
        capture.taken_at = utcnow() - packets.SPACING - timedelta(minutes=1)
    session.add_all(
        IncidentCapture(
            incident_id=likelier.id,
            host=ATTACKER,
            taken_at=utcnow() - packets.SPACING - timedelta(minutes=1),
            seconds=10,
            total=0,
            skipped=0,
            size=0,
            cut=False,
            protocols=[],
            packets=[],
        )
        for _ in range(packets.MOST)
    )
    session.commit()
    assert go(session, settings) is True
    assert asked[-1] == "45.33.1.8"


def test_only_the_first_packets_are_kept(
    session: Session, settings: Settings, connected: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    threat(session)
    taking(monkeypatch)
    monkeypatch.setattr(packets, "KEEP", 2)

    go(session, settings)

    (capture,) = kept(session)
    assert len(capture.packets) == 2
    assert capture.total == 6


def test_a_failed_capture_is_logged_and_waited_out(
    session: Session,
    settings: Settings,
    connected: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    threat(session)
    waits: list[float] = []

    async def refuse(*_: Any) -> captures.Capture:
        raise captures.CaptureFailed("ntopng said no.")

    async def sleep(seconds: float) -> None:
        waits.append(seconds)
        if len(waits) == 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(captures, "take", refuse)
    monkeypatch.setattr(asyncio, "sleep", sleep)
    caplog.set_level(logging.INFO)

    async def loop() -> None:
        await packets.run(new_session_for(session), settings, _record)

    running = loop()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(running)

    assert waits == [packets.RETRY.total_seconds()] * 2
    assert "ntopng said no." in caplog.text
    assert kept(session) == []


def test_a_surprise_is_logged_and_does_not_stop_the_loop(
    session: Session,
    settings: Settings,
    connected: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    threat(session)

    async def break_down(*_: Any) -> captures.Capture:
        raise RuntimeError("boom")

    async def sleep(_seconds: float) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(captures, "take", break_down)
    monkeypatch.setattr(asyncio, "sleep", sleep)

    async def loop() -> None:
        await packets.run(new_session_for(session), settings, _record)

    running = loop()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(running)

    assert "Couldn't capture the packets of a threat" in caplog.text


def test_nothing_is_asked_when_collecting_is_off(
    session: Session, settings: Settings, connected: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    threat(session)
    asked = taking(monkeypatch)

    async def sleep(_seconds: float) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "sleep", sleep)

    async def loop() -> None:
        await packets.run(new_session_for(session), settings, _record, enabled=False)

    running = loop()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(running)

    assert asked == []


def test_a_capture_of_an_incident_that_was_removed_meanwhile_is_not_kept(
    session: Session, settings: Settings, connected: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    found = threat(session)

    async def take(*args: Any) -> captures.Capture:
        session.delete(session.get(Incident, found.id))
        session.commit()
        return captures.parse(sample_ntopng_capture(str(args[3])))

    monkeypatch.setattr(captures, "take", take)

    assert go(session, settings) is True
    assert kept(session) == []


def test_the_captures_go_with_the_incident(
    session: Session, settings: Settings, connected: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    found = threat(session)
    taking(monkeypatch)
    go(session, settings)

    session.delete(session.get(Incident, found.id))
    session.commit()

    assert kept(session) == []


def test_the_page_lists_the_captures_latest_first(
    client: TestClient,
    csrf_token: str,
    session: Session,
    settings: Settings,
    connected: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    found = threat(session)
    taking(monkeypatch)
    go(session, settings)
    first = kept(session)[0]
    first.taken_at = utcnow() - timedelta(hours=1)
    session.commit()
    go(session, settings)

    body = client.get(f"/api/incidents/{found.id}/packets").json()

    assert body["captures"][0]["id"] != first.id
    latest = body["captures"][0]
    assert (latest["host"], latest["total"], latest["bytes"] > 0) == (ATTACKER, 6, True)
    assert latest["protocols"][0] == {"protocol": "TCP", "packets": 5}
    assert latest["packets"][0]["source"] == ATTACKER
    assert latest["packets"][0]["flags"] == "SYN"


def test_an_incident_without_captures_has_none_and_an_unknown_one_is_not_found(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    found = threat(session)

    assert client.get(f"/api/incidents/{found.id}/packets").json() == {"captures": []}
    assert client.get("/api/incidents/999999/packets").status_code == 404


def test_the_page_is_only_for_someone_signed_in(client: TestClient) -> None:
    assert client.get("/api/incidents/1/packets").status_code in (401, 403)
