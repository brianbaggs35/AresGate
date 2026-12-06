"""What the agents together say needs the owner, and the daily briefing, on the overview."""

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents import attention
from app.audit import Action
from app.models import AgentFindingReview, AuditEvent, Incident, VerdictRule
from app.models.base import utcnow
from tests.test_agents_api import BASE, item, ran, stored
from tests.test_incidents_search import incident as make_incident


def finding(severity: str, title: str, status: str = "new") -> dict[str, object]:
    return {**item(severity, title), "detail": f"{title} in detail", "status": status}


def test_with_no_agent_nothing_needs_anyone(client: TestClient, csrf_token: str) -> None:
    body = client.get(BASE).json()

    assert body["attention"] == []
    assert body["attention_total"] == 0
    assert body["briefing"] is None


def test_the_serious_findings_of_each_agents_last_run_are_listed_the_worst_first(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    hunter = stored(session, name="Hunter")
    scanner = stored(session, "exposure_scanner", name="Scanner")
    now = utcnow()
    ran(
        session,
        hunter,
        finished_at=now - timedelta(hours=5),
        findings=[finding("high", "An old one that is gone now")],
    )
    ran(
        session,
        hunter,
        finished_at=now - timedelta(hours=1),
        findings=[finding("medium", "Odd logins", "ongoing"), finding("info", "Routine")],
    )
    ran(
        session,
        scanner,
        finished_at=now - timedelta(hours=2),
        findings=[finding("critical", "Telnet")],
    )
    ran(
        session,
        scanner,
        "failed",
        finished_at=now,
        findings=[finding("critical", "From a failure")],
    )
    ran(session, stored(session, name="Quiet"), finished_at=now, findings=[finding("low", "Minor")])

    body = client.get(BASE).json()

    assert [(each["severity"], each["title"], each["status"]) for each in body["attention"]] == [
        ("critical", "Telnet", "new"),
        ("medium", "Odd logins", "ongoing"),
    ]
    first = body["attention"][0]
    assert first["agent_name"] == "Scanner"
    assert first["icon"] == "scan-search"
    assert first["detail"] == "Telnet in detail"
    assert body["attention_total"] == 2


def test_no_more_than_the_most_serious_are_shown_but_all_are_counted(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    agent = stored(session)
    many = [finding("medium", f"Thing {number}") for number in range(attention.SHOWN + 3)]
    ran(session, agent, finished_at=utcnow(), findings=[*many, finding("high", "The worst")])

    body = client.get(BASE).json()

    assert len(body["attention"]) == attention.SHOWN
    assert body["attention"][0]["title"] == "The worst"
    assert body["attention_total"] == attention.SHOWN + 4


def test_an_agent_made_from_a_template_that_is_gone_is_still_listed_with_a_robot(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    agent = stored(session, "retired", name="Old")
    ran(session, agent, finished_at=utcnow(), findings=[finding("high", "Still true")])

    shown = client.get(BASE).json()["attention"][0]

    assert shown["icon"] == "bot"


def test_the_newest_briefing_is_what_the_overview_carries(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    older = stored(session, "daily_briefing", name="Morning")
    newer = stored(session, "daily_briefing", name="Evening")
    empty = stored(session, "daily_briefing", name="Silent")
    now = utcnow()
    ran(session, older, finished_at=now - timedelta(days=1), summary="Yesterday was quiet.")
    ran(session, newer, finished_at=now - timedelta(hours=1), summary="Nothing needs you today.")
    ran(session, empty, finished_at=now, summary="")
    ran(session, stored(session, name="Hunter"), finished_at=now, summary="Not a briefing.")

    briefing = client.get(BASE).json()["briefing"]

    assert briefing["agent_name"] == "Evening"
    assert briefing["summary"] == "Nothing needs you today."


# -- clearing a finding from Mission control


def cites(*ids: int) -> list[dict[str, str]]:
    return [{"kind": "incident", "key": str(each), "label": f"Incident {each}"} for each in ids]


def review(
    client: TestClient, token: str, agent_id: int, title: str, decision: str, **more: object
) -> Any:
    return client.post(
        f"{BASE}/{agent_id}/findings/review",
        json={"title": title, "decision": decision, **more},
        headers={"X-CSRF-Token": token},
    )


def test_a_finding_lists_what_it_names(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    agent = stored(session)
    ran(
        session,
        agent,
        finished_at=utcnow(),
        findings=[{**finding("high", "Odd logins"), "cites": [*cites(4), {"kind": "device"}, "x"]}],
    )

    assert client.get(BASE).json()["attention"][0]["cites"] == [
        {"kind": "incident", "key": "4", "label": "Incident 4"}
    ]


@pytest.mark.parametrize("decision", ["verified", "safe"])
def test_a_finding_that_was_reviewed_is_no_longer_listed_and_not_counted(
    client: TestClient, csrf_token: str, session: Session, decision: str
) -> None:
    agent = stored(session)
    other = stored(session, name="Other")
    ran(
        session,
        agent,
        finished_at=utcnow(),
        findings=[finding("high", "Odd logins"), finding("medium", "Open port")],
    )
    ran(session, other, finished_at=utcnow(), findings=[finding("high", "Odd logins")])

    response = review(client, csrf_token, agent.id, "odd  LOGINS!", decision)

    assert response.status_code == 200
    assert response.json() == {"decision": decision, "incidents": 0, "verdicts": 0}
    body = client.get(BASE).json()
    assert sorted((each["agent_name"], each["title"]) for each in body["attention"]) == sorted(
        [(agent.name, "Open port"), (other.name, "Odd logins")]
    )
    assert body["attention_total"] == 2


def test_a_reviewed_finding_stays_cleared_when_the_agent_reports_it_again_and_comes_back_reworded(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    agent = stored(session)
    now = utcnow()
    ran(session, agent, finished_at=now - timedelta(hours=2), findings=[finding("high", "Telnet")])
    review(client, csrf_token, agent.id, "Telnet", "verified")
    ran(
        session,
        agent,
        finished_at=now - timedelta(hours=1),
        findings=[finding("high", "telnet", "ongoing")],
    )
    assert client.get(BASE).json()["attention"] == []

    ran(session, agent, finished_at=now, findings=[finding("high", "Telnet is open on the camera")])

    assert [each["title"] for each in client.get(BASE).json()["attention"]] == [
        "Telnet is open on the camera"
    ]


def test_a_decision_can_be_changed(client: TestClient, csrf_token: str, session: Session) -> None:
    agent = stored(session)
    ran(session, agent, finished_at=utcnow(), findings=[finding("high", "Telnet")])

    review(client, csrf_token, agent.id, "Telnet", "verified")
    assert review(client, csrf_token, agent.id, "Telnet", "safe").status_code == 200

    session.expire_all()
    [kept] = session.scalars(select(AgentFindingReview)).all()
    assert (kept.decision, kept.title) == ("safe", "Telnet")


def test_the_decision_is_in_the_activity_log(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    agent = stored(session)
    ran(session, agent, finished_at=utcnow(), findings=[finding("high", "Telnet")])

    review(client, csrf_token, agent.id, "Telnet", "safe")

    session.expire_all()
    [event] = session.scalars(
        select(AuditEvent).where(AuditEvent.action == Action.AGENT_FINDING_REVIEWED)
    ).all()
    assert event.detail == {"agent": agent.id, "decision": "safe", "incidents": 0, "verdicts": 0}


def test_marking_a_finding_safe_can_mark_the_incidents_it_names_safe_too(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    agent = stored(session)
    first = make_incident(session, "45.33.1.7")
    second = make_incident(session, "45.33.1.8")
    third = make_incident(session, "45.33.1.9")
    session.commit()
    ran(
        session,
        agent,
        finished_at=utcnow(),
        findings=[
            {**finding("high", "Scans"), "cites": [*cites(first.id, second.id), *cites(999999)]}
        ],
    )

    response = review(client, csrf_token, agent.id, "Scans", "safe", related=True)

    assert response.json() == {"decision": "safe", "incidents": 2, "verdicts": 2}
    session.expire_all()
    rules = session.scalars(select(VerdictRule)).all()
    assert sorted((str(rule.address), rule.verdict) for rule in rules) == [
        ("45.33.1.7", "not_suspicious"),
        ("45.33.1.8", "not_suspicious"),
    ]
    assert "Scans" in (rules[0].note or "")
    assert session.get(Incident, third.id) is not None


def test_a_finding_that_names_nothing_marks_nothing_safe(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    agent = stored(session)
    ran(session, agent, finished_at=utcnow(), findings=[finding("high", "Scans")])

    response = review(client, csrf_token, agent.id, "Scans", "safe", related=True)

    assert response.json() == {"decision": "safe", "incidents": 0, "verdicts": 0}
    assert session.scalars(select(VerdictRule)).all() == []


def test_only_a_finding_called_safe_can_mark_what_it_names_safe(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    agent = stored(session)
    ran(session, agent, finished_at=utcnow(), findings=[finding("high", "Scans")])

    response = review(client, csrf_token, agent.id, "Scans", "verified", related=True)

    assert response.status_code == 422
    assert client.get(BASE).json()["attention_total"] == 1


@pytest.mark.parametrize("agent", ["none", "gone"])
def test_a_finding_that_is_not_reported_is_not_found(
    client: TestClient, csrf_token: str, session: Session, agent: str
) -> None:
    found = stored(session)
    ran(session, found, finished_at=utcnow(), findings=[finding("high", "Scans")])
    target, title = (found.id, "Something else") if agent == "none" else (999999, "Scans")

    assert review(client, csrf_token, target, title, "safe").status_code == 404


def test_an_agent_that_has_not_finished_a_run_has_no_finding_to_decide_about(
    client: TestClient, csrf_token: str, session: Session
) -> None:
    quiet = stored(session, name="Quiet")
    ran(session, quiet, "failed", finished_at=utcnow(), findings=[finding("high", "Scans")])

    assert review(client, csrf_token, quiet.id, "Scans", "safe").status_code == 404


def test_deciding_is_only_for_someone_signed_in(client: TestClient) -> None:
    response = client.post(f"{BASE}/1/findings/review", json={"title": "x", "decision": "safe"})

    assert response.status_code in (401, 403)
