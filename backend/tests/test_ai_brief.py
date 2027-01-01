"""What every AI analyst of AresGate is told before it is asked anything."""

from app.ai import brief
from app.threats.settings import Tuning


def test_it_comes_with_the_playbook_and_what_the_owner_set_of_their_network() -> None:
    said = brief.start(Tuning(exposure="some", exposed_ports=(22,)))

    assert said.startswith(brief.PLAYBOOK)
    assert "on these ports: 22." in said


def test_without_anything_set_it_says_so() -> None:
    assert "hasn't said" in brief.start(Tuning())


def test_it_is_long_enough_for_a_provider_to_cache_it() -> None:
    # OpenAI's GPT-6 models don't cache a prompt shorter than 1,024 tokens; a token is about four
    # characters, and the system notice and the question come with it.
    assert len(brief.PLAYBOOK) > 2000
