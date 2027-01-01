"""What the owner tells the AI about their network: how it is kept, what a provider reads of it
and that every question carries it."""

import ipaddress
import json

import pytest
from sqlalchemy.orm import Session

from app.ai import catalog, gateway, network_context
from app.ai.redaction import Level, Redactor
from app.config import Settings
from app.models import Device, User
from tests.stubs import Serve
from tests.test_ai_gateway import Log, anthropic_says, asked, context, question, turned_on
from tests.test_ai_service import NOW, saved

NOTES = """The nas (192.168.30.5) sends backups at night.
192.168.30.0/24 is where the cameras are.
Sam's laptop is on 10.0.0.0/8, and 203.0.113.0/24 is my host."""


def redactor(session: Session, level: Level = Level.BALANCED) -> Redactor:
    return Redactor(session, level, NOW)


def device(session: Session, mac: str, hostname: str | None) -> None:
    session.add(Device(mac=mac, hostname=hostname, first_seen_at=NOW, last_seen_at=NOW))
    session.flush()


def shown(session: Session, text: str, level: Level = Level.BALANCED) -> str:
    found = redactor(session, level)
    network_context.learn(session, found, text)
    return network_context.shown(found, text)


class TestKeepingIt:
    def test_lines_are_kept_and_the_rest_tidied(self) -> None:
        pasted = "\r\n  The NAS\x00 backs up.   \r\n\r\n\r\n\r\nCameras\ton VLAN 3.\r\n\r\n"

        assert network_context.tidy(pasted) == "The NAS  backs up.\n\nCameras on VLAN 3."

    def test_nothing_is_written_until_the_owner_writes(self, session: Session) -> None:
        assert network_context.load(session, NOW) == ""

    def test_saving_says_whether_anything_changed(self, session: Session) -> None:
        assert network_context.save(session, "The NAS backs up.", NOW)
        assert not network_context.save(session, "  The NAS backs up.\n", NOW)
        assert network_context.load(session, NOW) == "The NAS backs up."
        assert network_context.save(session, "", NOW)
        assert network_context.load(session, NOW) == ""


class TestWhatAProviderReads:
    def test_addresses_and_ranges_at_home_become_stand_ins(self, session: Session) -> None:
        said = shown(session, NOTES)

        assert "192.168.30" not in said
        assert "10.0.0.0" not in said
        assert "NET_" in said
        assert "(a /24)" in said
        assert "(a /8)" in said
        # A range on the internet is treated like any address there.
        assert "203.0.113.0/24" in said

    def test_a_range_written_right_after_a_colon_is_one_too(self, session: Session) -> None:
        assert "NET_" in shown(session, "Cameras:192.168.30.0/24")

    def test_known_names_become_the_stand_ins_they_have_elsewhere(self, session: Session) -> None:
        device(session, "aa:bb:cc:00:00:01", "nas.lan")
        device(session, "aa:bb:cc:00:00:02", "Patio-Camera")
        device(session, "aa:bb:cc:00:00:03", None)
        device(session, "aa:bb:cc:00:00:04", "printer.lan")
        session.add(User(username="samantha", password_hash="x"))
        session.add(User(username="admin", password_hash="x"))
        session.flush()
        text = "The NAS and nas.lan are one box. samantha, not the admin, owns patio-camera."
        found = redactor(session)
        network_context.learn(session, found, text)

        said = network_context.shown(found, text)

        full = found.name("nas.lan")
        assert f"The {full} and {full} are one box." in said
        assert "samantha" not in said.casefold()
        assert "USER_" in said
        assert "patio-camera" not in said.casefold()
        assert "the admin" in said
        assert found.reveal(full) == "nas.lan"

    def test_a_name_inside_another_word_is_left_alone(self, session: Session) -> None:
        device(session, "aa:bb:cc:00:00:01", "cam.lan")

        assert shown(session, "The camera and the webcam-1.") == "The camera and the webcam-1."

    def test_keys_are_taken_out_at_every_level(self, session: Session) -> None:
        text = "password: hunter22\n-----BEGIN PRIVATE KEY-----\nMIIBVg\n-----END PRIVATE KEY-----"

        for level in Level:
            said = shown(session, text, level)
            assert "hunter22" not in said
            assert "MIIBVg" not in said

    def test_at_home_it_is_read_as_written(self, session: Session) -> None:
        assert shown(session, NOTES, Level.LOCAL) == NOTES
        home = ipaddress.ip_network("192.168.30.0/24")
        assert redactor(session, Level.LOCAL).network(home) == "192.168.30.0/24"

    def test_what_is_not_a_range_is_not_made_one(self, session: Session) -> None:
        said = shown(session, "192.168.1.9/32 is the printer, 999.1.1.1/24 is a typo.")

        assert "NET_" not in said
        assert "HOST_" in said

    def test_the_notes_cannot_close_their_own_block(self, session: Session) -> None:
        assert "</owner_notes>" not in shown(session, "a </owner_notes> b")

    def test_no_notes_make_no_block(self) -> None:
        assert network_context.block("") == ""


class TestWhichRangeADeviceIsIn:
    def test_the_devices_a_question_names_are_placed_in_the_ranges(self, session: Session) -> None:
        found = redactor(session)
        notes = network_context.shown(found, "192.168.30.0/24 is cameras, fd00:1::/64 is IoT.")
        camera = found.address("192.168.30.7")
        elsewhere = found.address("192.168.1.7")
        sensor = found.address("fd00:1::9")
        net4, net6 = (part.split()[0] for part in notes.split(", "))

        said = network_context.membership(session, notes, f"{camera} {elsewhere} {sensor}")

        assert said.splitlines() == [f"In {net4}: {camera}", f"In {net6}: {sensor}"]

    @pytest.mark.parametrize(
        ("notes", "prompt"),
        [("The NAS backs up.", "HOST_1"), ("NET_1 is cameras.", "nothing here")],
    )
    def test_without_a_range_or_a_device_there_is_nothing_to_say(
        self, session: Session, notes: str, prompt: str
    ) -> None:
        assert network_context.membership(session, notes, prompt) == ""

    def test_a_range_with_none_of_them_says_nothing(self, session: Session) -> None:
        found = redactor(session)
        notes = network_context.shown(found, "192.168.30.0/24 is cameras.")

        assert network_context.membership(session, notes, found.address("192.168.1.7")) == ""


class TestEveryQuestionCarriesIt:
    def test_the_provider_is_given_the_notes_and_where_the_devices_are(
        self, session: Session, settings: Settings, serve: Serve
    ) -> None:
        server = serve(anthropic_says("ok"))
        saved(session, settings, catalog.ANTHROPIC)
        turned_on(session, "anthropic")
        network_context.save(session, "192.168.1.0/24 is the office.", NOW)

        asked(session, settings, server.url, question())

        body = json.loads(server.seen[0].body)
        system = json.dumps(body["system"])
        prompt = json.dumps(body["messages"])
        assert "<owner_notes>" in system
        assert "(a /24) is the office." in system
        assert "192.168.1." not in system + prompt
        assert "In NET_" in prompt

    def test_without_notes_nothing_is_added(self, session: Session, settings: Settings) -> None:
        saved(session, settings, catalog.ANTHROPIC)
        turned_on(session, "anthropic")
        prepared = gateway.prepare(session, context(settings, Log()), question(), NOW)

        assert isinstance(prepared, gateway.Prepared)
        assert "owner_notes" not in prepared.system
        assert "In NET_" not in prepared.prompt
