"""Autopilot: off until it is turned on, and then what it does by itself and how that is taken
back."""

import asyncio
from contextlib import suppress
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.agents.reviews import record as record_review
from app.ai import clearing, clearing_settings, service
from app.audit import Action
from app.autopilot import pilot, run
from app.autopilot import settings as switch
from app.config import Settings
from app.models import (
    Agent,
    AgentFindingReview,
    AiProvider,
    AiTriage,
    AuditEvent,
    AutopilotAction,
    AutopilotSettings,
    Incident,
    IncidentFamily,
    VerdictRule,
)
from app.models.base import utcnow
from app.review import settings as review_settings
from tests.test_agents_api import item, ran, stored
from tests.test_ai_clearing import NOW, read, scan
from tests.test_incidents_engine import alert, store
from tests.test_incidents_engine import run as run_engine
from tests.test_incidents_search import incident

BASE = "/api/autopilot"


def on(session: Session) -> None:
    switch.save(session, True, utcnow())


def quiet(session: Session, name: str, **changes: object) -> Incident:
    """An incident that isn't serious and has had nothing new for days."""
    fields: dict[str, object] = {
        "severity": 1,
        "confidence": 20,
        "first_seen_at": utcnow() - timedelta(days=6),
        "last_seen_at": utcnow() - timedelta(days=5),
        **changes,
    }
    return incident(session, name, **fields)


def passed(session: Session) -> pilot.Result:
    found = pilot.pass_once(session, utcnow())
    session.flush()
    return found


def actions(session: Session) -> list[AutopilotAction]:
    return list(session.scalars(select(AutopilotAction).order_by(AutopilotAction.id)))


def audited(session: Session, action: Action) -> list[AuditEvent]:
    return list(session.scalars(select(AuditEvent).where(AuditEvent.action == action.value)))


class TestTheSwitch:
    def test_it_is_off_until_it_is_turned_on(self, session: Session) -> None:
        assert not switch.enabled(session)
        assert switch.save(session, False, utcnow()) is False
        assert session.get(AutopilotSettings, 1) is None

        assert switch.save(session, True, utcnow()) is True
        assert switch.enabled(session)
        assert switch.save(session, False, utcnow()) is True
        assert not switch.enabled(session)

    def test_off_it_leaves_the_other_settings_as_they_are(self, session: Session) -> None:
        assert review_settings.in_effect(session) == review_settings.Policy()
        assert clearing_settings.in_effect(session) == clearing_settings.Policy()

    def test_on_nothing_waits_for_review_and_the_ai_clears_by_itself(
        self, session: Session
    ) -> None:
        clearing_settings.save(
            session, clearing_settings.Policy(mode="off", minimum=90, daily_cap=5), utcnow()
        )
        on(session)

        assert review_settings.in_effect(session).mode == "auto"
        in_effect = clearing_settings.in_effect(session)
        assert (in_effect.mode, in_effect.minimum, in_effect.daily_cap) == ("automatic", 90, 200)
        # What the owner saved is untouched, so turning it off brings it back.
        assert review_settings.load(session).mode == "all"
        assert clearing_settings.load(session).mode == "off"

    def test_off_a_pass_does_nothing(self, session: Session) -> None:
        quiet(session, "203.0.113.20")

        assert not passed(session).changed
        assert actions(session) == []


class TestReviewing:
    def test_what_waited_for_the_owner_counts(self, session: Session) -> None:
        found = incident(session, "203.0.113.21")
        family = IncidentFamily(
            key="k",
            source="wazuh",
            label="Kind",
            reach="internet",
            review="pending",
            ai_class="noise",
        )
        session.add_all([read(found, review="pending"), family])
        session.flush()
        on(session)

        result = passed(session)

        assert result.reviewed == 2
        assert session.scalars(select(AiTriage.review)).one() == "auto"
        assert family.review == "auto"
        session.refresh(found)
        assert found.ai_class == "noise"


class TestClassifying:
    def test_what_the_ai_suggested_clearing_is_cleared(
        self, session: Session, settings: Settings
    ) -> None:
        found = scan(session, settings)
        session.add(read(found))
        session.commit()
        clearing_settings.save(session, clearing_settings.Policy(mode="suggest"), utcnow())
        on(session)

        result = pilot.pass_once(session, NOW)

        assert result.cleared == 1
        [rule] = session.scalars(select(VerdictRule)).all()
        assert rule.given_by == "ai"
        session.refresh(found)
        assert found.verdict == "not_suspicious"

    @pytest.mark.parametrize(
        ("allowed", "per_pass", "cleared"),
        [(True, 1, 1), (False, 20, 0)],
        ids=["no more than a pass takes", "one that can no longer be cleared"],
    )
    def test_what_is_left_waiting_is_for_a_later_pass(
        self,
        session: Session,
        settings: Settings,
        monkeypatch: pytest.MonkeyPatch,
        allowed: bool,
        per_pass: int,
        cleared: int,
    ) -> None:
        first = scan(session, settings)
        store(session, settings, alert(NOW, n=3, src_address="203.0.113.32"))
        run_engine(session)
        second = session.scalars(select(Incident).where(Incident.id != first.id)).one()
        session.add_all([read(first), read(second)])
        session.commit()
        clearing_settings.save(session, clearing_settings.Policy(mode="suggest"), utcnow())
        on(session)
        monkeypatch.setattr(pilot, "CLEARS_A_PASS", per_pass)
        if not allowed:
            # Changed since it was listed, as another pass or the owner can do.
            def nothing(*_: object) -> None:
                """Stands in for ``clearing.clear``: the incident was not cleared."""

            monkeypatch.setattr(clearing, "clear", nothing)

        assert pilot.pass_once(session, NOW).cleared == cleared


class TestCleaningUp:
    def test_old_quiet_incidents_are_resolved_and_can_be_put_back(self, session: Session) -> None:
        old = quiet(session, "203.0.113.23")
        on(session)

        assert passed(session).closed == 1

        assert old.status == "resolved"
        [action] = actions(session)
        assert (action.kind, action.incident_ids) == ("stale", [old.id])
        assert action.title == "Closed 1 incident nothing had touched for days"
        [event] = audited(session, Action.AUTOPILOT_TIDIED)
        assert event.detail == {"kind": "stale", "incidents": 1}

        pilot.undo(session, action, utcnow())
        session.flush()

        assert old.status == "open"
        with pytest.raises(pilot.Undone):
            pilot.undo(session, action, utcnow())
        # And it is not closed again, since its status has now been set.
        assert passed(session).closed == 0
        assert old.status == "open"

    def test_repeats_are_resolved_and_one_stays(self, session: Session) -> None:
        seen = utcnow() - timedelta(days=2)
        twins = [
            quiet(session, f"203.0.113.{n}", title="Scan", last_seen_at=seen) for n in (24, 25, 26)
        ]
        on(session)

        assert passed(session).closed == 2

        assert sorted(item.status for item in twins) == ["open", "resolved", "resolved"]
        [action] = actions(session)
        assert action.kind == "duplicates"
        assert action.title == "Closed 2 incidents saying the same as one that stays"
        assert "stays open" in action.detail

    def test_what_only_knocked_is_resolved_after_a_quiet_day(self, session: Session) -> None:
        knocked = incident(
            session,
            "203.0.113.27",
            severity=3,
            confidence=95,
            knocking=True,
            block="203.0.113.0/24",
            last_seen_at=utcnow() - timedelta(days=2),
        )
        today = incident(
            session,
            "203.0.113.28",
            severity=3,
            confidence=95,
            knocking=True,
            block="203.0.113.0/24",
            last_seen_at=utcnow() - timedelta(hours=2),
        )
        on(session)

        assert passed(session).closed == 1

        assert (knocked.status, today.status) == ("resolved", "open")
        assert actions(session)[0].kind == "knocked"

    @pytest.mark.parametrize(
        "changes",
        [
            {"severity": 4},
            {"severity": 3},
            {"confidence": 95},
            {"status": "investigating"},
            {"status_changed_at": utcnow()},
            {"verdict": "threat"},
            {"last_seen_at": utcnow() - timedelta(hours=2)},
        ],
        ids=["critical", "serious", "sure", "taken up", "reopened", "a threat", "still going"],
    )
    def test_what_is_the_owners_or_still_going_is_left(
        self, session: Session, changes: dict[str, Any]
    ) -> None:
        found = quiet(session, "203.0.113.29", **changes)
        before = found.status
        on(session)

        assert passed(session).closed == 0
        assert found.status == before

    def test_what_it_did_is_forgotten_after_a_while(self, session: Session) -> None:
        session.add(
            AutopilotAction(
                kind="stale", key="old", title="Old", created_at=utcnow() - timedelta(days=91)
            )
        )
        session.flush()

        passed(session)

        assert actions(session) == []


def settled_finding(title: str, *cited: Incident, severity: str = "high") -> dict[str, object]:
    cites = [{"kind": "incident", "key": str(found.id), "label": ""} for found in cited]
    return {**item(severity, title), "cites": cites}


class TestFindings:
    def agent(self, session: Session, *findings: dict[str, object]) -> Agent:
        hunter = stored(session, name="Hunter")
        ran(session, hunter, finished_at=utcnow(), findings=list(findings))
        return hunter

    def test_one_that_cites_only_what_needs_nobody_is_cleared_and_can_be_listed_again(
        self, session: Session
    ) -> None:
        handled = incident(session, "203.0.113.30", status="resolved")
        hunter = self.agent(session, settled_finding("Probing", handled))
        on(session)

        assert passed(session).findings == 1

        [review] = session.scalars(select(AgentFindingReview)).all()
        assert (review.agent_id, review.decision) == (hunter.id, "verified")
        [action] = actions(session)
        assert (action.kind, action.title) == ("finding", "Cleared a finding of Hunter")

        pilot.undo(session, action, utcnow())
        session.flush()

        assert session.scalars(select(AgentFindingReview)).all() == []
        assert passed(session).findings == 0

    def test_the_rest_are_left_to_the_owner(self, session: Session) -> None:
        threat = incident(session, "203.0.113.31", severity=4, confidence=90)
        handled = incident(session, "203.0.113.32", status="resolved")
        gone = {**item("high", "Gone"), "cites": [{"kind": "incident", "key": "999999"}]}
        device = {**item("high", "Device"), "cites": [{"kind": "device", "key": "1"}]}
        hunter = self.agent(
            session,
            settled_finding("Still a threat", threat),
            settled_finding("Critical", handled, severity="critical"),
            settled_finding("Low", handled, severity="low"),
            settled_finding("Already decided", handled),
            item("high", "Cites nothing"),
            gone,
            device,
        )
        record_review(session, hunter.id, "Already decided", "safe", utcnow())
        on(session)

        assert passed(session).findings == 0
        assert actions(session) == []


class TestTheApi:
    def test_it_is_only_for_someone_signed_in(self, client: TestClient, account: object) -> None:
        answers = [
            client.get(BASE),
            client.put(BASE, json={"enabled": True}),
            client.post(f"{BASE}/actions/1/undo"),
        ]

        assert [answer.status_code for answer in answers] == [401, 401, 401]

    def test_a_new_install_has_it_off(self, client: TestClient, csrf_token: str) -> None:
        assert client.get(BASE).json() == {
            "enabled": False,
            "ai": False,
            "reads": False,
            "updated_at": None,
            "actions": [],
        }

    def test_it_is_turned_on_and_the_change_is_recorded(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        headers = {"X-CSRF-Token": csrf_token}

        client.put(BASE, json={"enabled": True}, headers=headers)
        answer = client.put(BASE, json={"enabled": True}, headers=headers)

        assert answer.json()["enabled"] is True
        [event] = audited(session, Action.AUTOPILOT_CHANGED)
        assert event.detail == {"enabled": True}
        assert client.get("/api/review/settings").json()["autopilot"] is True
        assert client.get("/api/ai/clearing").json()["autopilot"] is True

    def test_it_says_whether_the_ai_is_there_to_do_its_part(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        session.add(AiProvider(provider="anthropic", model="m"))
        session.flush()
        chosen = service.usage(session, utcnow())
        chosen.enabled, chosen.provider, chosen.usage_level = True, "anthropic", "medium"
        session.commit()

        found = client.get(BASE).json()

        assert (found["ai"], found["reads"]) == (True, True)

    def test_what_it_did_is_listed_and_taken_back(
        self, client: TestClient, csrf_token: str, session: Session
    ) -> None:
        old = quiet(session, "203.0.113.33")
        on(session)
        passed(session)
        session.commit()
        headers = {"X-CSRF-Token": csrf_token}
        [listed] = client.get(BASE).json()["actions"]
        assert (listed["kind"], listed["incidents"], listed["undone_at"]) == (
            "stale",
            [old.id],
            None,
        )

        undone = client.post(f"{BASE}/actions/{listed['id']}/undo", headers=headers)
        again = client.post(f"{BASE}/actions/{listed['id']}/undo", headers=headers)
        missing = client.post(f"{BASE}/actions/999999/undo", headers=headers)

        assert undone.json()["undone_at"] is not None
        assert (again.status_code, missing.status_code) == (409, 404)
        session.expire_all()
        assert old.status == "open"
        [event] = audited(session, Action.AUTOPILOT_UNDONE)
        assert event.detail == {"kind": "stale", "incidents": 1}


class TestTheLoop:
    def test_a_pass_is_saved(self, session: Session, engine: Engine) -> None:
        old = quiet(session, "203.0.113.34")
        on(session)
        session.commit()

        assert run.run_once(lambda: Session(engine)).closed == 1

        session.expire_all()
        assert old.status == "resolved"

    @pytest.mark.parametrize("enabled", [True, False])
    def test_it_looks_again_and_survives_a_failure(
        self, monkeypatch: pytest.MonkeyPatch, enabled: bool
    ) -> None:
        looks: list[int] = []

        def broken(_: object) -> None:
            looks.append(1)
            raise RuntimeError("the database isn't up")

        monkeypatch.setattr(run, "run_once", broken)

        async def briefly() -> None:
            with suppress(TimeoutError):
                async with asyncio.timeout(0.2):
                    await run.run(Session, enabled=enabled, interval=timedelta(0))

        asyncio.run(briefly())

        assert bool(looks) is enabled
