"""What is learned of an address, said for the AI."""

from app.probes import said
from tests.test_probes_learning import source


def test_a_scanner_is_said_with_everything_that_makes_it_one() -> None:
    row = source(
        "45.33.32.156",
        "scanner",
        scans=5,
        days=3,
        ports=40,
        others=2,
        escalations=0,
        internet_scanner=True,
        ai_quiet=1,
        owner_call="scanner",
    )

    assert said.line(row, "ADDRESS-1") == (
        "ADDRESS-1: AresGate treats it as a known scanner, and sets aside its scanning; "
        "5 incidents of only scanning on 3 different days, across 40 ports; "
        "2 other incidents, 0 of which went beyond scanning; "
        "GreyNoise has seen it scan the whole internet; "
        "an AI that read one of its incidents called it a probe or noise; "
        "the owner said it is a scanner"
    )


def test_an_address_that_turned_says_it_went_on_to_more() -> None:
    row = source("45.33.32.156", "turned", scans=1, days=1, ports=1, others=1, escalations=1)

    line = said.line(row, "ADDRESS-1")

    assert "scanned before and AresGate has since seen it do more than scan" in line
    assert "1 incident of only scanning on 1 different day, across 1 port" in line
    assert "1 other incident, 1 of which went beyond scanning" in line


def test_what_is_only_watched_and_what_the_owner_called_loud_say_so() -> None:
    assert "has not called it a scanner yet" in said.line(source("1.1.1.1", "watching"), "A")
    assert "keep what it does loud" in said.line(source("1.1.1.1", "loud"), "A")
