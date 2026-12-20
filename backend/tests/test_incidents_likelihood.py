"""The order that puts what is most likely a real attack first, which the Threats page uses."""

from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.incidents import queries
from app.threats.settings import Tuning
from tests.test_probes_learning import source
from tests.test_threats_lanes import NOW, incident


def listed(session: Session, tuning: Tuning | None = None) -> list[str]:
    page = queries.search(
        session, verdicts=[], where=[], limit=50, offset=0, order="likely", tuning=tuning
    )
    return [found.subject for found in page.incidents]


def keep(session: Session, subject: str, **changes: Any) -> None:
    session.add(incident(subject=subject, **changes))
    session.flush()


class TestTheMostLikelyComeFirst:
    def test_the_owners_threat_comes_before_a_chain_and_before_an_ai_that_is_sure(
        self, session: Session
    ) -> None:
        keep(session, "ai-sure", confidence=20, ai_class="attack", ai_confidence=90)
        keep(session, "chain", confidence=20, stages=["recon", "access"])
        keep(session, "owner", confidence=20, verdict="threat")

        assert listed(session)[0] == "owner"

    def test_what_the_ai_is_sure_of_comes_before_what_the_rules_alone_say(
        self, session: Session
    ) -> None:
        keep(session, "rules", confidence=85, severity=4)
        keep(session, "ai-sure", confidence=30, ai_class="compromise", ai_confidence=95)

        assert listed(session) == ["ai-sure", "rules"]

    def test_an_ai_that_is_not_sure_comes_before_the_rules_alone_and_after_one_that_is(
        self, session: Session
    ) -> None:
        keep(session, "rules", confidence=85)
        keep(session, "unsure", confidence=40, ai_class="attack", ai_confidence=50)
        keep(session, "sure", confidence=40, ai_class="attack", ai_confidence=90)

        assert listed(session) == ["sure", "unsure", "rules"]

    def test_what_the_ai_judged_background_comes_last_however_serious(
        self, session: Session
    ) -> None:
        keep(session, "scan", confidence=70, severity=4, ai_class="probe", ai_confidence=60)
        keep(session, "quiet", confidence=30, severity=1)

        assert listed(session) == ["quiet", "scan"]

    def test_only_a_known_scanners_scanning_comes_last_with_what_the_ai_set_aside(
        self, session: Session
    ) -> None:
        keep(session, "scanner", confidence=90, severity=3, scanner=True)
        keep(session, "rules", confidence=30)

        assert listed(session) == ["rules", "scanner"]

    def test_an_address_that_scanned_and_then_tried_to_get_in_comes_first(
        self, session: Session
    ) -> None:
        session.add(source("203.0.113.7", "turned"))
        keep(session, "203.0.113.7", confidence=20)
        keep(session, "rules", confidence=95, severity=4)

        assert listed(session) == ["203.0.113.7", "rules"]

    def test_inside_the_rules_alone_the_surer_comes_first(self, session: Session) -> None:
        keep(session, "a", confidence=60)
        keep(session, "b", confidence=70)

        assert listed(session) == ["b", "a"]

    def test_inside_what_the_ai_thinks_is_an_attack_the_greater_of_the_two_numbers_counts(
        self, session: Session
    ) -> None:
        keep(session, "rules", confidence=70, ai_class="attack", ai_confidence=40)
        keep(session, "ai", confidence=30, ai_class="attack", ai_confidence=60)

        assert listed(session) == ["rules", "ai"]

    def test_inside_what_the_ai_thinks_is_nothing_the_lower_of_the_two_counts(
        self, session: Session
    ) -> None:
        keep(session, "less-sure-it-is-nothing", confidence=70, ai_class="probe", ai_confidence=30)
        keep(session, "sure-it-is-nothing", confidence=70, ai_class="probe", ai_confidence=90)

        assert listed(session) == ["less-sure-it-is-nothing", "sure-it-is-nothing"]

    def test_the_rest_breaks_the_tie_by_severity_and_then_by_what_is_newest(
        self, session: Session
    ) -> None:
        keep(session, "older", confidence=60, severity=3, last_seen_at=NOW - timedelta(hours=1))
        keep(session, "newer", confidence=60, severity=3)
        keep(session, "worse", confidence=60, severity=4, last_seen_at=NOW - timedelta(hours=2))

        assert listed(session) == ["worse", "newer", "older"]

    def test_the_owners_bar_for_a_sure_ai_is_the_one_in_the_settings(
        self, session: Session
    ) -> None:
        keep(session, "rules", confidence=50)
        keep(session, "ai", confidence=40, ai_class="attack", ai_confidence=70)

        assert listed(session, Tuning(threat_from=65))[0] == "ai"
        # Under a bar of 90 the AI's 70 doesn't make it more than the rules say, but it still
        # thinks it is an attack, which comes before an incident nobody has judged.
        assert listed(session, Tuning(threat_from=90))[0] == "ai"
