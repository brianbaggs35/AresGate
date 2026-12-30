"""Every asset is read once for the pages that ask within the minute, and again after a change the
owner makes or after the minute has passed, so the Assets and Devices pages of a network with
thousands of devices don't each wait for all of them."""

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.answers import AnswerCache
from app.api.deps import INVENTORY_SECONDS
from app.assets import inventory
from app.devices import seen
from app.models import Interface, utcnow
from e2e import factories
from e2e.factories import AssetSpec, Listed

ASSETS = "/api/assets"
DEVICES = "/api/devices"
LAPTOP_IP = "192.168.1.20"


class Clock:
    """Time that moves when a test says."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock(app: FastAPI) -> Clock:
    clock = Clock()
    app.state.answers = AnswerCache(clock=clock)
    return clock


@pytest.fixture
def reads(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """One entry for each time the whole inventory was read."""
    read: list[int] = []
    load = inventory.load

    def counting(db: Session, now: Any, own: Any = ()) -> Any:
        read.append(len(read))
        return load(db, now)

    monkeypatch.setattr(inventory, "load", counting)
    return read


@pytest.fixture
def weeks(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """One entry for each time the week's events were counted for every address."""
    read: list[int] = []
    read_week = seen.read_week

    def counting(db: Session, now: Any, own: Any = ()) -> Any:
        read.append(len(read))
        return read_week(db, now, own)

    monkeypatch.setattr(seen, "read_week", counting)
    return read


@pytest.fixture
def stocked(session: Session) -> None:
    session.add(Interface(name="Home", role="home", networks=["192.168.1.0/24"], position=0))
    factories.assets(
        session,
        utcnow(),
        [
            AssetSpec(
                hostname="laptop",
                mac="00:11:22:0a:0b:0c",
                addresses=(LAPTOP_IP,),
                listed=(Listed("opnsense", "arp", 1),),
            )
        ],
        [],
    )
    session.commit()


class TestReadOnceForTheMinute:
    def test_the_pages_that_ask_within_the_minute_share_one_read(
        self, client: TestClient, csrf_token: str, clock: Clock, reads: list[int], stocked: None
    ) -> None:
        client.get(ASSETS)
        clock.now += INVENTORY_SECONDS - 1
        client.get(ASSETS)
        client.get(DEVICES)
        client.get(f"{DEVICES}/{LAPTOP_IP}")

        assert reads == [0]

    def test_it_is_read_again_once_the_minute_has_passed(
        self, client: TestClient, csrf_token: str, clock: Clock, reads: list[int], stocked: None
    ) -> None:
        client.get(ASSETS)
        clock.now += INVENTORY_SECONDS + 1
        client.get(ASSETS)

        assert reads == [0, 1]

    def test_what_the_owner_changes_is_read_again_at_once(
        self, client: TestClient, csrf_token: str, clock: Clock, reads: list[int], stocked: None
    ) -> None:
        listed = client.get(ASSETS).json()["items"]
        key = listed[0]["key"]
        assert listed[0]["profile"] is None

        changed = client.put(
            f"{ASSETS}/{key}/profile",
            json={"kind": "laptop"},
            headers={"X-CSRF-Token": csrf_token},
        )
        after = client.get(ASSETS).json()["items"][0]

        assert changed.status_code == 200
        assert after["profile"]["kind"] == "laptop"
        assert len(reads) >= 2

    def test_a_page_of_one_asset_is_made_from_the_kept_read_too(
        self, client: TestClient, csrf_token: str, clock: Clock, reads: list[int], stocked: None
    ) -> None:
        key = client.get(ASSETS).json()["items"][0]["key"]

        page = client.get(f"{ASSETS}/{key}")

        assert page.status_code == 200
        assert reads == [0]

    def test_a_download_of_the_list_uses_it_as_well(
        self, client: TestClient, csrf_token: str, clock: Clock, reads: list[int], stocked: None
    ) -> None:
        client.get(ASSETS)
        client.get(f"{ASSETS}/export")
        client.get(f"{DEVICES}/export")

        assert reads == [0]


class TestTheWeekIsCountedOnceForTheMinute:
    def test_the_list_and_its_download_share_one_count(
        self, client: TestClient, csrf_token: str, clock: Clock, weeks: list[int], stocked: None
    ) -> None:
        client.get(DEVICES)
        client.get(DEVICES, params={"q": "laptop"})
        client.get(f"{DEVICES}/export")

        assert weeks == [0]

    def test_it_is_counted_again_once_the_minute_has_passed(
        self, client: TestClient, csrf_token: str, clock: Clock, weeks: list[int], stocked: None
    ) -> None:
        client.get(DEVICES)
        clock.now += INVENTORY_SECONDS + 1
        client.get(DEVICES)

        assert weeks == [0, 1]


class TestKeepingWhatIsBuilt:
    def test_a_shorter_time_can_be_asked_for(self, session: Session) -> None:
        clock = Clock()
        cache = AnswerCache(seconds=15, clock=clock)
        built: list[str] = []

        def build() -> str:
            built.append("x")
            return "x"

        cache.keep("it", session, build, 5)
        clock.now += 4
        cache.keep("it", session, build, 5)
        clock.now += 2
        cache.keep("it", session, build, 5)

        assert built == ["x", "x"]
        session.rollback()
