"""The end-to-end tests' harness: the baseline, cleaning the database and making records."""

import base64
import json
import socket
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import coverage
import httpx2
import pytest
from coverage.data import CoverageData
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app import config as config_module
from app.agents import service as agents_service
from app.alerts import destinations
from app.autopilot import settings as autopilot_settings
from app.collectors import health
from app.collectors.health import WORKER, WorkerState
from app.config import Settings
from app.db import get_session
from app.integrations import netguard, registry, service
from app.integrations.service import Submission
from app.models import (
    Agent,
    AgentRun,
    CollectorHealth,
    Event,
    Incident,
    SystemInfo,
    User,
    WorkerBeat,
    utcnow,
)
from app.security import passwords, setup_code
from e2e import factories
from e2e import stand_ins as stand_in_module
from e2e.api import STAND_INS
from e2e.baseline import (
    BASELINE_ACCOUNT,
    BASELINE_SYSTEM_INFO,
    BASELINE_TIME,
    FRESH_INSTALL_SETUP_CODE,
)
from e2e.coverage_report import current_measurement
from e2e.main import create_e2e_app
from e2e.stand_ins import Seen, opnsense
from tests.helpers import ORIGIN

WEBHOOK_ID = "1234567890123456789"
WEBHOOK_TOKEN = "Zk3-_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_x"


@pytest.fixture
def harness(settings: Settings, session: Session) -> FastAPI:
    def request_session() -> Iterator[Session]:
        try:
            yield session
        finally:
            session.rollback()

    app = create_e2e_app(settings)
    app.dependency_overrides[get_session] = request_session
    return app


@pytest.fixture
def e2e(harness: FastAPI) -> Iterator[TestClient]:
    with TestClient(harness, base_url=ORIGIN, headers={"Origin": ORIGIN}) as client:
        yield client


def system_info(session: Session) -> dict[str, str]:
    return {row.key: row.value for row in session.scalars(select(SystemInfo))}


def usernames(session: Session) -> list[str]:
    return [user.username for user in session.scalars(select(User))]


@pytest.mark.parametrize("environment", ["production", "development"])
def test_the_harness_refuses_to_run_outside_a_test_server(
    settings: Settings, environment: str
) -> None:
    elsewhere = settings.model_copy(update={"environment": environment})
    with pytest.raises(RuntimeError, match="ARESGATE_ENVIRONMENT=test"):
        create_e2e_app(elsewhere)


def test_the_harness_lets_integrations_run_on_the_same_machine(harness: FastAPI) -> None:
    assert harness.state.address_policy is netguard.HOME_NETWORK_AND_LOOPBACK


def test_the_harness_takes_its_settings_from_the_environment(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("e2e.main.get_settings", lambda: settings)

    with TestClient(create_e2e_app(), base_url=ORIGIN) as client:
        assert client.get("/api/__test__/baseline").status_code == 200


def test_the_production_app_has_no_harness(client: TestClient) -> None:
    for path in ("baseline", "fixtures", "coverage"):
        assert client.get(f"/api/__test__/{path}").status_code == 404
    assert client.post("/api/__test__/database/clean").status_code == 404


def test_the_baseline_describes_what_it_loads(e2e: TestClient, session: Session) -> None:
    described = e2e.get("/api/__test__/baseline").json()
    e2e.post("/api/__test__/database/clean")

    assert described == {
        "system_info": BASELINE_SYSTEM_INFO,
        "account": {
            "username": BASELINE_ACCOUNT.username,
            "password": BASELINE_ACCOUNT.password,
        },
        "fresh_install_setup_code": FRESH_INSTALL_SETUP_CODE,
    }
    assert system_info(session) == BASELINE_SYSTEM_INFO
    assert {row.updated_at for row in session.scalars(select(SystemInfo))} == {BASELINE_TIME}


def test_the_baseline_account_can_sign_in(e2e: TestClient, session: Session) -> None:
    e2e.post("/api/__test__/database/clean")

    response = e2e.post(
        "/api/auth/login",
        json={"username": BASELINE_ACCOUNT.username, "password": BASELINE_ACCOUNT.password},
    )

    assert response.status_code == 200
    assert usernames(session) == [BASELINE_ACCOUNT.username]


def test_the_account_is_hashed_once_however_many_times_the_baseline_loads(
    e2e: TestClient, session: Session
) -> None:
    e2e.post("/api/__test__/database/clean")
    first = session.scalars(select(User)).one().password_hash
    e2e.post("/api/__test__/database/clean")

    assert session.scalars(select(User)).one().password_hash == first


def test_the_fixtures_are_listed_with_what_they_hold(e2e: TestClient) -> None:
    listed = e2e.get("/api/__test__/fixtures").json()

    assert [fixture["name"] for fixture in listed] == ["baseline", "fresh-install"]
    assert all(fixture["description"] for fixture in listed)


def test_the_row_counts_say_what_each_table_holds(e2e: TestClient, session: Session) -> None:
    e2e.post("/api/__test__/database/clean")
    expected = {
        "address_names": 0,
        "agent_finding_reviews": 0,
        "agent_handoffs": 0,
        "agent_plan_steps": 0,
        "agent_proposals": 0,
        "agent_runs": 0,
        "agent_settings": 0,
        "agent_steps": 0,
        "agents": 0,
        "asset_profiles": 0,
        "review_feedback": 0,
        "review_settings": 0,
        "ai_aliases": 0,
        "ai_calls": 0,
        "ai_clear_vetoes": 0,
        "ai_clearing_settings": 0,
        "ai_conversations": 0,
        "ai_denied_proposals": 0,
        "ai_messages": 0,
        "ai_providers": 0,
        "ai_settings": 0,
        "ai_triage": 0,
        "alert_deliveries": 0,
        "alert_destinations": 0,
        "audit_events": 0,
        "autopilot_actions": 0,
        "autopilot_settings": 0,
        "collector_health": 0,
        "credentials": 0,
        "dashboard_layouts": 0,
        "dashboard_visits": 0,
        "device_addresses": 0,
        "device_identities": 0,
        "device_sources": 0,
        "devices": 0,
        "host_listings": 0,
        "host_packages": 0,
        "host_ports": 0,
        "host_systems": 0,
        "host_traits": 0,
        "event_retention": 0,
        "events": 0,
        "incident_captures": 0,
        "incident_chains": 0,
        "incident_families": 0,
        "incident_signals": 0,
        "incidents": 0,
        "integration_api_calls": 0,
        "integration_connections": 0,
        "interface_feeds": 0,
        "interfaces": 0,
        "known_destinations": 0,
        "login_throttles": 0,
        "metric_retention": 0,
        "metric_samples": 0,
        "metric_series": 0,
        "noise_settings": 0,
        "smtp_settings": 0,
        "nvd_cves": 0,
        "passkey_challenges": 0,
        "passkeys": 0,
        "probe_sources": 0,
        "recovery_codes": 0,
        "retention_settings": 0,
        "saved_searches": 0,
        "saved_views": 0,
        "system_info": len(BASELINE_SYSTEM_INFO),
        "threat_intel_lookups": 0,
        "threat_intel_overrides": 0,
        "threat_intel_subjects": 0,
        "threat_settings": 0,
        "traffic_baselines": 0,
        "totp_credentials": 0,
        "user_sessions": 0,
        "users": 1,
        "verdict_rules": 0,
        "worker_beats": 0,
    }
    assert e2e.get("/api/__test__/database/counts").json() == expected

    factories.system_info(session)
    session.commit()

    counts = e2e.get("/api/__test__/database/counts").json()
    assert counts == {**expected, "system_info": len(BASELINE_SYSTEM_INFO) + 1}


def test_cleaning_replaces_everything_with_the_baseline(e2e: TestClient, session: Session) -> None:
    factories.system_info(session, key="left-behind")
    session.commit()

    response = e2e.post("/api/__test__/database/clean")

    assert response.status_code == 200
    assert response.json() == {
        "fixture": "baseline",
        "tables_emptied": [
            "incident_signals",
            "incident_captures",
            "alert_deliveries",
            "ai_triage",
            "ai_denied_proposals",
            "incidents",
            "agent_steps",
            "agent_proposals",
            "agent_plan_steps",
            "agent_handoffs",
            "user_sessions",
            "traffic_baselines",
            "totp_credentials",
            "saved_views",
            "recovery_codes",
            "passkeys",
            "passkey_challenges",
            "metric_samples",
            "interface_feeds",
            "incident_families",
            "host_ports",
            "host_packages",
            "device_sources",
            "device_identities",
            "device_addresses",
            "dashboard_visits",
            "dashboard_layouts",
            "ai_settings",
            "ai_messages",
            "agent_settings",
            "agent_runs",
            "agent_finding_reviews",
            "worker_beats",
            "verdict_rules",
            "users",
            "threat_settings",
            "threat_intel_subjects",
            "threat_intel_overrides",
            "threat_intel_lookups",
            "system_info",
            "smtp_settings",
            "saved_searches",
            "review_settings",
            "review_feedback",
            "retention_settings",
            "probe_sources",
            "nvd_cves",
            "noise_settings",
            "metric_series",
            "metric_retention",
            "login_throttles",
            "known_destinations",
            "interfaces",
            "integration_connections",
            "integration_api_calls",
            "incident_chains",
            "host_traits",
            "host_systems",
            "host_listings",
            "events",
            "event_retention",
            "devices",
            "credentials",
            "collector_health",
            "autopilot_settings",
            "autopilot_actions",
            "audit_events",
            "asset_profiles",
            "alert_destinations",
            "ai_providers",
            "ai_conversations",
            "ai_clearing_settings",
            "ai_clear_vetoes",
            "ai_calls",
            "ai_aliases",
            "agents",
            "address_names",
        ],
    }
    assert system_info(session) == BASELINE_SYSTEM_INFO


def test_the_fresh_install_has_no_account_and_waits_for_its_setup_code(
    e2e: TestClient, session: Session
) -> None:
    e2e.post("/api/__test__/database/clean")

    response = e2e.post("/api/__test__/fixtures/fresh-install")

    assert response.json()["fixture"] == "fresh-install"
    assert usernames(session) == []
    assert set(system_info(session)) == {setup_code.KEY}
    assert e2e.get("/api/setup/status").json() == {"setup_required": True}


def test_the_fresh_install_can_be_set_up_with_its_known_code(
    e2e: TestClient, session: Session
) -> None:
    e2e.post("/api/__test__/fixtures/fresh-install")

    response = e2e.post(
        "/api/setup",
        json={
            "code": FRESH_INSTALL_SETUP_CODE,
            "username": "admin1",
            "password": "an e2e passphrase for owners",
        },
    )

    assert response.status_code == 201
    assert usernames(session) == ["admin1"]


def test_a_fixture_that_does_not_exist_is_refused(e2e: TestClient) -> None:
    assert e2e.post("/api/__test__/fixtures/nonsense").status_code == 422


def test_a_factory_fills_in_what_it_is_not_given(e2e: TestClient, session: Session) -> None:
    first = e2e.post("/api/__test__/factories/system-info", json={})
    second = e2e.post("/api/__test__/factories/system-info", json={})

    assert first.status_code == second.status_code == 201
    assert first.json()["value"] == factories.DEFAULT_VALUE
    assert first.json()["key"] != second.json()["key"]
    assert set(system_info(session)) == {first.json()["key"], second.json()["key"]}


def test_a_factory_keeps_what_it_is_given(e2e: TestClient, session: Session) -> None:
    response = e2e.post(
        "/api/__test__/factories/system-info", json={"key": "chosen", "value": "kept"}
    )

    assert response.json()["key"] == "chosen"
    assert response.json()["value"] == "kept"
    assert system_info(session) == {"chosen": "kept"}


def test_coverage_is_the_measurement_the_api_runs_under() -> None:
    assert current_measurement() is coverage.Coverage.current()


def test_coverage_needs_the_api_to_run_under_it(e2e: TestClient, harness: FastAPI) -> None:
    harness.dependency_overrides[current_measurement] = lambda: None

    response = e2e.get("/api/__test__/coverage")

    assert response.status_code == 404
    assert "coverage" in response.json()["detail"]


def test_coverage_comes_back_as_an_html_report_and_lcov(
    e2e: TestClient, harness: FastAPI, tmp_path: Path
) -> None:
    # Coverage data for part of one module, as if the API had run it.
    data_file = tmp_path / ".coverage"
    data = CoverageData(basename=str(data_file))
    data.add_lines({str(Path(config_module.__file__).resolve()): [1, 3, 4, 8, 9]})
    data.write()
    measurement = coverage.Coverage(data_file=str(data_file), config_file=False)
    measurement.load()
    harness.dependency_overrides[current_measurement] = lambda: measurement

    response = e2e.get("/api/__test__/coverage")

    assert response.status_code == 200
    report = response.json()
    files = {entry["path"]: base64.b64decode(entry["content"]) for entry in report["files"]}
    assert "html/index.html" in files
    assert b"config.py" in files["lcov.info"]
    assert 0 < report["percent_covered"] < 100


def test_an_account_can_be_made_to_order(e2e: TestClient, session: Session) -> None:
    chosen = e2e.post(
        "/api/__test__/factories/account", json={"username": "Chosen", "password": "kept as given"}
    )
    invented = e2e.post("/api/__test__/factories/account", json={})

    assert chosen.status_code == invented.status_code == 201
    assert chosen.json() == {"username": "chosen", "password": "kept as given"}
    assert invented.json()["username"].startswith("factory-")
    assert invented.json()["password"] == factories.DEFAULT_PASSWORD
    assert sorted(usernames(session)) == sorted(["chosen", invented.json()["username"]])
    stored = session.scalars(select(User).where(User.username == "chosen")).one()
    assert passwords.verify_password("kept as given", stored.password_hash)


@pytest.fixture
def stand_ins() -> Iterator[None]:
    yield
    STAND_INS.stop_all()


def reachable(url: str) -> bool:
    try:
        with socket.create_connection((urlsplit(url).hostname or "", urlsplit(url).port or 0), 2):
            return True
    except OSError:
        return False


@pytest.mark.usefixtures("stand_ins")
def test_a_stand_in_can_be_started_for_a_test_to_connect_to(e2e: TestClient) -> None:
    plain = e2e.post("/api/__test__/stand-ins", json={"kind": "ntopng", "token": "a-token"})
    secure = e2e.post(
        "/api/__test__/stand-ins",
        json={
            "kind": "opnsense",
            "api_key": "a-key",
            "api_secret": "a-secret",
            "services": ["suricata"],
        },
    )

    assert plain.status_code == secure.status_code == 201
    assert plain.json()["kind"] == "ntopng"
    assert plain.json()["url"].startswith("http://127.0.0.1:")
    assert plain.json()["fingerprint"] is None
    assert secure.json()["url"].startswith("https://127.0.0.1:")
    assert secure.json()["fingerprint"].count(":") == 31
    assert reachable(plain.json()["url"])
    assert reachable(secure.json()["url"])


def test_an_opnsense_stand_in_has_services_running_stopped_and_not_installed() -> None:
    handler = opnsense("a-key", "a-secret", {"suricata"}, stopped={"openvpn"})
    login = "Basic " + base64.b64encode(b"a-key:a-secret").decode()

    def status_of(path: str) -> tuple[int, str]:
        answer = handler(Seen("GET", path, {"authorization": login}, b""))
        return answer.status, str(answer.body)

    assert status_of("/api/openvpn/service/search_sessions") == (200, '{"status": "stopped"}')
    assert status_of("/api/wireguard/service/status")[0] == 404
    assert "running" in status_of("/api/ids/service/status")[1]


@pytest.mark.usefixtures("stand_ins")
def test_the_collectors_read_the_alerts_agents_and_states_of_the_wazuh_stand_in(
    e2e: TestClient, session: Session, settings: Settings
) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins",
        json={"kind": "wazuh", "username": "u", "password": "p"},
    ).json()
    connection = Submission(
        url=started["url"],
        tls_mode="pinned",
        tls_ca_pem=None,
        tls_fingerprint=started["fingerprint"],
        options={"username": "u"},
        secrets={"password": "p"},
    )
    service.save(
        session,
        settings,
        netguard.HOME_NETWORK_AND_LOOPBACK,
        registry.INTEGRATIONS["wazuh"],
        {"manager": connection, "indexer": connection},
        utcnow(),
    )
    session.commit()

    for _ in range(2):
        assert e2e.post("/api/__test__/collectors/run").status_code == 204

    session.expire_all()
    records = {
        (item.collector, item.connection): item for item in session.scalars(select(CollectorHealth))
    }
    assert sorted(records) == [
        ("connection-check", "indexer"),
        ("connection-check", "manager"),
        ("wazuh-agents", "manager"),
        ("wazuh-alerts", "indexer"),
        ("wazuh-inventory", "indexer"),
        ("wazuh-vulnerabilities", "indexer"),
    ]
    assert {item.consecutive_failures for item in records.values()} == {0}
    # The second run found the alerts, the agent that stopped and the flaws stored already.
    assert records["wazuh-alerts", "indexer"].last_items == 0
    assert records["wazuh-agents", "manager"].last_items == 0
    assert records["wazuh-vulnerabilities", "indexer"].last_items == 0
    # The inventory counts the machines it read, every time.
    assert records["wazuh-inventory", "indexer"].last_items == 2
    counts = e2e.get("/api/__test__/database/counts").json()
    # Four alerts of the last half hour, the one agent that stopped reporting and three flaws.
    assert counts["events"] == 8
    # Two machines with the ports that listen (three) and the software (three) they report.
    assert (counts["host_systems"], counts["host_ports"], counts["host_packages"]) == (2, 3, 3)
    # The four states of the agents, counted twice.
    assert (counts["metric_series"], counts["metric_samples"]) == (4, 8)


@pytest.mark.usefixtures("stand_ins")
def test_the_collectors_read_the_hosts_interface_and_alerts_of_the_ntopng_stand_in(
    e2e: TestClient, session: Session, settings: Settings
) -> None:
    started = e2e.post("/api/__test__/stand-ins", json={"kind": "ntopng", "token": "t"}).json()
    service.save(
        session,
        settings,
        netguard.HOME_NETWORK_AND_LOOPBACK,
        registry.INTEGRATIONS["ntopng"],
        {
            "api": Submission(
                url=started["url"],
                tls_mode="system",
                tls_ca_pem=None,
                tls_fingerprint=None,
                options={"auth": "token", "interface_id": 0},
                secrets={"token": "t"},
            )
        },
        utcnow(),
    )
    session.commit()

    for _ in range(2):
        assert e2e.post("/api/__test__/collectors/run").status_code == 204

    session.expire_all()
    records = {item.collector: item for item in session.scalars(select(CollectorHealth))}
    assert sorted(records) == [
        "connection-check",
        "ntopng-alert-counters",
        "ntopng-alerts",
        "ntopng-flows",
        "ntopng-host-details",
        "ntopng-hosts",
        "ntopng-interface",
        "ntopng-notices",
        "ntopng-protocols",
    ]
    assert {item.consecutive_failures for item in records.values()} == {0}
    # The second run read the same alerts and found them stored already; it listed the three
    # local hosts again and measured the interface again.
    assert {key: item.last_items for key, item in records.items() if key != "connection-check"} == {
        "ntopng-alert-counters": 4,
        "ntopng-alerts": 0,
        "ntopng-flows": 0,
        "ntopng-host-details": 2,
        "ntopng-hosts": 3,
        "ntopng-interface": 12,
        "ntopng-notices": 0,
        "ntopng-protocols": 9,
    }
    counts = e2e.get("/api/__test__/database/counts").json()
    # Two flow alerts and two host alerts of the last half hour, and none of the older one, two
    # flows that have a score and four notices of other kinds.
    assert counts["events"] == 10
    # Five readings of each of three hosts, twelve of the interface, four alert counts and nine
    # protocols, taken twice.
    assert (counts["metric_series"], counts["metric_samples"]) == (40, 80)
    # The two hosts ntopng has details of.
    assert counts["host_traits"] == 2
    # The two hosts in the broadcast domain.
    assert counts["devices"] == 2


@pytest.mark.usefixtures("stand_ins")
def test_a_stand_in_of_a_kind_that_does_not_exist_is_refused(e2e: TestClient) -> None:
    response = e2e.post("/api/__test__/stand-ins", json={"kind": "nothing"})

    assert response.status_code == 422


@pytest.mark.usefixtures("stand_ins")
def test_the_stand_ins_can_be_stopped(e2e: TestClient) -> None:
    started = e2e.post("/api/__test__/stand-ins", json={"kind": "crowdsec", "api_key": "k"}).json()

    response = e2e.delete("/api/__test__/stand-ins")

    assert response.status_code == 204
    assert not reachable(started["url"])


@pytest.mark.usefixtures("stand_ins")
@pytest.mark.parametrize("reset", ["/database/clean", "/fixtures/fresh-install"])
def test_putting_the_database_back_stops_the_stand_ins_too(e2e: TestClient, reset: str) -> None:
    started = e2e.post("/api/__test__/stand-ins", json={"kind": "crowdsec", "api_key": "k"}).json()
    assert reachable(started["url"])

    e2e.post(f"/api/__test__{reset}")

    assert not reachable(started["url"])


@pytest.mark.usefixtures("stand_ins")
@pytest.mark.parametrize("reset", ["clean", "stop"])
def test_an_ai_stand_in_takes_the_place_of_the_provider_until_it_is_stopped(
    e2e: TestClient, harness: FastAPI, reset: str
) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins",
        json={
            "kind": "anthropic",
            "api_key": "k",
            "models": ["claude-haiku-5-5"],
            "provider": "anthropic",
        },
    )

    assert started.status_code == 201
    assert harness.state.ai_origins == {"anthropic": started.json()["url"]}
    assert reachable(started.json()["url"])

    if reset == "clean":
        e2e.post("/api/__test__/database/clean")
    else:
        e2e.delete("/api/__test__/stand-ins")

    assert harness.state.ai_origins == {}
    assert not reachable(started.json()["url"])


@pytest.mark.usefixtures("stand_ins")
def test_an_ai_stand_in_that_is_not_for_a_provider_changes_nothing_about_where_they_are(
    e2e: TestClient, harness: FastAPI
) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins", json={"kind": "ollama", "models": ["llama3.2:3b"]}
    )

    assert started.status_code == 201
    assert harness.state.ai_origins == {}


@pytest.mark.usefixtures("stand_ins")
@pytest.mark.parametrize("reset", ["clean", "stop"])
def test_a_discord_stand_in_takes_the_place_of_discord_until_it_is_stopped(
    e2e: TestClient, harness: FastAPI, reset: str
) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins", json={"kind": "discord", "webhook": "1/a-token"}
    ).json()

    assert harness.state.alert_origin == started["url"]

    if reset == "clean":
        e2e.post("/api/__test__/database/clean")
    else:
        e2e.delete("/api/__test__/stand-ins")

    assert harness.state.alert_origin is None
    assert not reachable(started["url"])


@pytest.mark.usefixtures("stand_ins")
def test_what_a_stand_in_was_asked_can_be_read_back(e2e: TestClient) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins", json={"kind": "discord", "webhook": "1/a-token"}
    ).json()
    agent = {"User-Agent": "DiscordBot (https://example.test, 1.0)"}
    httpx2.post(f"{started['url']}/api/webhooks/1/a-token", json={"content": "hi"}, headers=agent)
    httpx2.post(f"{started['url']}/api/webhooks/1/a-token", content=b"{nope", headers=agent)

    asked = e2e.get(f"/api/__test__/stand-ins/{started['id']}/requests").json()

    assert [(item["method"], item["path"], item["body"]) for item in asked] == [
        ("POST", "/api/webhooks/1/a-token", {"content": "hi"}),
        ("POST", "/api/webhooks/1/a-token", None),
    ]
    assert asked[0]["user_agent"] == "DiscordBot (https://example.test, 1.0)"


def test_nothing_was_asked_of_a_stand_in_that_is_not_running(e2e: TestClient) -> None:
    assert e2e.get("/api/__test__/stand-ins/nothing/requests").json() == []


@pytest.mark.usefixtures("stand_ins")
def test_an_ollama_stand_in_answers_402_for_the_models_that_need_a_paid_plan(
    e2e: TestClient,
) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins",
        json={"kind": "ollama", "models": ["free:1b", "big:675b"], "paid": ["big:675b"]},
    ).json()

    def ask(model: str) -> int:
        return httpx2.post(f"{started['url']}/api/chat", json={"model": model}).status_code

    assert ask("big:675b") == 402
    assert ask("free:1b") == 200


def test_the_production_app_cannot_start_a_stand_in(client: TestClient) -> None:
    started = client.post("/api/__test__/stand-ins", json={"kind": "ntopng"})
    stopped = client.delete("/api/__test__/stand-ins")

    assert started.status_code == 404
    assert stopped.status_code == 404


# ---- Collectors ------------------------------------------------------------------------------


def worker_status(e2e: TestClient, state: str) -> int:
    return e2e.put("/api/__test__/collectors/worker", json={"state": state}).status_code


def test_the_worker_can_be_made_to_look_running_stopped_or_absent(
    e2e: TestClient, session: Session
) -> None:
    def beat() -> WorkerBeat | None:
        session.expire_all()
        return session.get(WorkerBeat, WORKER)

    assert worker_status(e2e, "running") == 204
    running = beat()
    assert running is not None
    assert health.worker_state(running, utcnow(), enabled=True) == WorkerState.RUNNING

    assert worker_status(e2e, "stopped") == 204
    stopped = beat()
    assert stopped is not None
    assert health.worker_state(stopped, utcnow(), enabled=True) == WorkerState.STOPPED

    assert worker_status(e2e, "absent") == 204
    assert beat() is None


def test_a_worker_status_has_to_be_one_the_harness_knows(e2e: TestClient) -> None:
    assert worker_status(e2e, "sideways") == 422


@pytest.mark.usefixtures("stand_ins")
def test_the_collectors_run_when_asked_against_the_stand_ins(
    e2e: TestClient, session: Session, settings: Settings
) -> None:
    started = e2e.post("/api/__test__/stand-ins", json={"kind": "crowdsec", "api_key": "k"}).json()
    service.save(
        session,
        settings,
        netguard.HOME_NETWORK_AND_LOOPBACK,
        registry.INTEGRATIONS["crowdsec"],
        {
            "lapi": Submission(
                url=started["url"],
                tls_mode="system",
                tls_ca_pem=None,
                tls_fingerprint=None,
                options={},
                secrets={"api_key": "k"},
            )
        },
        utcnow(),
    )
    session.commit()

    response = e2e.post("/api/__test__/collectors/run")

    assert response.status_code == 204
    session.expire_all()
    records = session.scalars(select(CollectorHealth).order_by(CollectorHealth.collector)).all()
    assert [(item.collector, item.integration, item.consecutive_failures) for item in records] == [
        ("connection-check", "crowdsec", 0),
        ("crowdsec-decisions", "crowdsec", 0),
    ]
    assert all(item.last_success_at is not None for item in records)
    # The bans made here, and not the one from the community blocklist.
    assert session.scalar(select(func.count()).select_from(Event)) == 4


@pytest.mark.usefixtures("stand_ins")
def test_the_collectors_read_the_log_alerts_metrics_and_devices_of_the_opnsense_stand_in(
    e2e: TestClient, session: Session, settings: Settings
) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins",
        json={
            "kind": "opnsense",
            "api_key": "k",
            "api_secret": "s",
            "services": ["suricata", "dnsmasq", "kea", "crowdsec"],
        },
    ).json()
    service.save(
        session,
        settings,
        netguard.HOME_NETWORK_AND_LOOPBACK,
        registry.INTEGRATIONS["opnsense"],
        {
            "api": Submission(
                url=started["url"],
                tls_mode="pinned",
                tls_ca_pem=None,
                tls_fingerprint=started["fingerprint"],
                options={},
                secrets={"api_key": "k", "api_secret": "s"},
            )
        },
        utcnow(),
    )
    session.commit()

    for _ in range(2):
        assert e2e.post("/api/__test__/collectors/run").status_code == 204

    session.expire_all()
    records = {item.collector: item for item in session.scalars(select(CollectorHealth))}
    assert sorted(records) == [
        "connection-check",
        "opnsense-arp-table",
        "opnsense-cpu-usage",
        "opnsense-crowdsec-alerts",
        "opnsense-crowdsec-decisions",
        "opnsense-dnsmasq-leases",
        "opnsense-firewall-log",
        "opnsense-gateway-status",
        "opnsense-interface-traffic",
        "opnsense-kea-leases",
        "opnsense-suricata-alerts",
        "opnsense-system-health",
    ]
    assert {item.consecutive_failures for item in records.values()} == {0}
    # The second run read the same lines and alerts and found them stored already.
    assert records["opnsense-firewall-log"].last_items == 0
    assert records["opnsense-suricata-alerts"].last_items == 0
    assert records["opnsense-crowdsec-alerts"].last_items == 0
    assert records["opnsense-crowdsec-decisions"].last_items == 0
    # Each run measures again, so what it read is new, and lists the devices again.
    assert {
        key: item.last_items for key, item in records.items() if key.startswith("opnsense-")
    } == {
        "opnsense-arp-table": 3,
        "opnsense-cpu-usage": 1,
        "opnsense-crowdsec-alerts": 0,
        "opnsense-crowdsec-decisions": 0,
        "opnsense-dnsmasq-leases": 2,
        "opnsense-firewall-log": 0,
        "opnsense-kea-leases": 1,
        "opnsense-gateway-status": 4,
        "opnsense-interface-traffic": 14,
        "opnsense-suricata-alerts": 0,
        "opnsense-system-health": 9,
    }
    counts = e2e.get("/api/__test__/database/counts").json()
    # Three lines of the firewall's log, two alerts of Suricata, two bans of CrowdSec (not the one
    # from the community blocklist or the one that ran out) and two alerts of CrowdSec.
    assert counts["events"] == 9
    # 29 things measured, twice: the bans in force are one of them.
    assert (counts["metric_series"], counts["metric_samples"]) == (29, 58)
    # Three devices in the ARP table, two with leases from Dnsmasq (one of them the laptop that is
    # in the table too) and one from Kea, each with one address.
    assert (counts["devices"], counts["device_addresses"]) == (5, 5)


def test_what_the_dashboard_shows_can_be_made_to_order(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/activity",
        json={
            "alerts": {"critical": 1, "medium": 2},
            "blocked": {"203.0.113.9": 3, "198.51.100.7": 1},
            "traffic": {"igc0": 80},
            "devices": 2,
            "collectors": ["ok", "problem"],
        },
    )

    assert made.status_code == 201
    # Two readings of two counters, every five minutes for three hours.
    assert made.json() == {"alerts": 3, "blocked": 4, "samples": 74, "devices": 2, "collectors": 2}
    signed_in = e2e.post(
        "/api/auth/login",
        json={"username": BASELINE_ACCOUNT.username, "password": BASELINE_ACCOUNT.password},
    )
    assert signed_in.status_code == 200
    shown = e2e.get("/api/dashboard").json()
    assert shown["alerts"]["total"] == 3
    assert shown["alerts"]["highest"] == "critical"
    assert [item["severity"] for item in shown["recent_alerts"]] == ["critical", "medium", "medium"]
    assert shown["blocked"]["top_sources"] == [
        {"address": "203.0.113.9", "count": 3},
        {"address": "198.51.100.7", "count": 1},
    ]
    assert shown["devices"] == {"total": 2, "new": 2}
    [interface] = shown["traffic"]
    speeds = [speed for speed in interface["received"] if speed is not None]
    assert interface["interface"] == "igc0"
    assert speeds
    assert all(speed == pytest.approx(80_000_000) for speed in speeds)
    listed = e2e.get("/api/collectors").json()["collectors"]
    assert [item["state"] for item in listed] == ["ok", "problem"]
    assert all(item["integration"] == "opnsense" for item in listed)


def test_an_alert_that_keeps_coming_can_be_made_to_order(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/activity",
        json={
            "alerts": {"low": 1},
            "repeated": [
                {
                    "source": "ntopng",
                    "signature": "Blacklisted flow",
                    "severity": "high",
                    "count": 7,
                }
            ],
        },
    )

    assert made.status_code == 201
    assert made.json()["alerts"] == 8
    e2e.post(
        "/api/auth/login",
        json={"username": BASELINE_ACCOUNT.username, "password": BASELINE_ACCOUNT.password},
    )
    noise = e2e.get("/api/dashboard").json()["noise"]
    [first, *_] = noise["signatures"]
    assert (first["source"], first["signature"], first["severity"], first["count"]) == (
        "ntopng",
        "Blacklisted flow",
        "high",
        7,
    )
    assert (first["from_addresses"], first["to_addresses"]) == (3, 5)


@pytest.mark.parametrize("state", ["waiting", "ok", "problem", "late"])
def test_a_collector_can_be_made_to_be_in_any_state(e2e: TestClient, state: str) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post("/api/__test__/factories/activity", json={"collectors": [state]})
    e2e.post(
        "/api/auth/login",
        json={"username": BASELINE_ACCOUNT.username, "password": BASELINE_ACCOUNT.password},
    )

    [listed] = e2e.get("/api/collectors").json()["collectors"]

    assert listed["state"] == state


def test_an_empty_request_stores_nothing(e2e: TestClient) -> None:
    made = e2e.post("/api/__test__/factories/activity", json={})

    assert made.json() == {"alerts": 0, "blocked": 0, "samples": 0, "devices": 0, "collectors": 0}


def sign_in(e2e: TestClient) -> None:
    signed_in = e2e.post(
        "/api/auth/login",
        json={"username": BASELINE_ACCOUNT.username, "password": BASELINE_ACCOUNT.password},
    )
    assert signed_in.status_code == 200


def test_incidents_can_be_made_to_order(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/incidents",
        json={
            "incidents": [
                {
                    "severity": "critical",
                    "programs": ["wazuh", "opnsense"],
                    "signals": 4,
                    "ban": True,
                    "minutes_ago": 5,
                    "device_name": "nas",
                },
                {"address": "8.8.4.4", "severity": "low", "minutes_ago": 90, "status": "resolved"},
                {"severity": "medium", "status": "investigating", "device": "192.168.1.30"},
            ]
        },
    )

    # Four alerts and a ban, one, and one.
    assert made.status_code == 201
    assert made.json() == {"signals": 7, "incidents": 3}
    sign_in(e2e)
    listed = e2e.get("/api/incidents", params={"limit": 10}).json()
    assert listed["total"] == 3
    assert listed["counts"] == {"open": 1, "investigating": 1, "resolved": 1, "dismissed": 0}
    by_subject = {item["subject"]: item for item in listed["items"]}
    assert set(by_subject) == {"93.184.216.34", "8.8.4.4", "1.1.1.1"}
    attack = by_subject["93.184.216.34"]
    assert (attack["severity"], attack["signal_count"], attack["banned"]) == ("critical", 5, True)
    assert [source["key"] for source in attack["sources"]] == ["crowdsec", "opnsense", "wazuh"]
    assert by_subject["8.8.4.4"]["status"] == "resolved"
    assert by_subject["1.1.1.1"]["status"] == "investigating"
    detail = e2e.get(f"/api/incidents/{attack['id']}").json()
    assert [device["hostname"] for device in detail["devices"]] == ["nas"]
    assert len(detail["signals"]) == 5


def test_an_incident_can_be_made_to_have_been_quiet_for_days(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/incidents",
        json={"incidents": [{"address": "8.8.4.4", "severity": "low", "idle_days": 4}]},
    )

    assert made.status_code == 201
    sign_in(e2e)
    [item] = e2e.get("/api/incidents").json()["items"]
    assert item["subject"] == "8.8.4.4"
    quiet = utcnow() - datetime.fromisoformat(item["last_seen_at"])
    assert timedelta(days=3, hours=23) < quiet < timedelta(days=4, hours=1)
    assert item["first_seen_at"] <= item["last_seen_at"]


def test_incidents_can_be_made_with_what_was_done_about_them(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/incidents",
        json={
            "incidents": [
                {
                    "address": "8.8.4.4",
                    "ban": True,
                    "ban_left": "3h59m12s",
                    "blocks": 2,
                    "blocks_after_ban": 3,
                    "dropped": 1,
                    "minutes_ago": 30,
                },
                {"address": "1.1.1.1", "ban": True, "ban_left": "", "minutes_ago": 30},
                {"address": "9.9.9.9", "ban": True, "ban_left": "5m", "minutes_ago": 300},
            ]
        },
    )

    assert made.status_code == 201
    sign_in(e2e)
    by_subject = {
        item["subject"]: item["response"] for item in e2e.get("/api/incidents").json()["items"]
    }
    banned = by_subject["8.8.4.4"]
    assert banned["state"] == "banned"
    assert (banned["blocked"], banned["blocked_since_ban"], banned["dropped"]) == (5, 3, 1)
    assert banned["bans"][0]["scenario"] == "crowdsecurity/ssh-bf"
    assert banned["bans"][0]["origin"] == "CrowdSec's own detection"
    # Without the time left, the ban is taken to hold; a short one has run out long ago.
    assert by_subject["1.1.1.1"]["state"] == "banned"
    assert by_subject["1.1.1.1"]["bans"][0]["ends_at"] is None
    assert by_subject["9.9.9.9"]["state"] == "ban_ended"


def test_a_bot_sweeping_from_a_block_in_waves_is_one_incident(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/incidents",
        json={
            "incidents": [
                {
                    "address": "8.8.4.10",
                    "scan": True,
                    "signals": 6,
                    "neighbours": 2,
                    "waves": 2,
                    "ports": [22, 80, 443],
                },
                # More bursts than signals can't be made: there are as many as there are signals.
                {"address": "1.1.1.1", "signals": 2, "waves": 5},
            ]
        },
    )

    assert made.status_code == 201
    assert made.json() == {"signals": 8, "incidents": 2}
    sign_in(e2e)
    listed = e2e.get("/api/incidents", params={"limit": 10}).json()["items"]
    sweep, pair = sorted(listed, key=lambda item: item["subject"], reverse=True)
    assert (sweep["subject"], sweep["signal_count"], sweep["neighbours"]) == ("8.8.4.10", 6, 2)
    assert (sweep["activities"], sweep["waves"], sweep["port_count"]) == (["scan"], 2, 3)
    assert (pair["subject"], pair["signal_count"], pair["waves"]) == ("1.1.1.1", 2, 2)
    detail = e2e.get(f"/api/incidents/{sweep['id']}").json()
    assert detail["ports"] == [22, 80, 443]
    assert detail["grouping"][0].startswith("Signals from 3 addresses of 8.8.4.0/24")


def test_an_incident_can_go_on_to_exploit_and_compromise_and_be_seen_by_two_programs(
    e2e: TestClient,
) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/incidents",
        json={
            "incidents": [
                {
                    "address": "8.8.4.4",
                    "scan": True,
                    "signals": 2,
                    "exploit": True,
                    "compromise": True,
                    "twin": "opnsense",
                },
                {"address": "1.1.1.1", "scan": True, "signals": 3},
            ]
        },
    )

    # Two scans and the two things it went on to do, and the scans again from the other program.
    assert made.json() == {"signals": 2 + 2 + 2 + 3, "incidents": 2}
    sign_in(e2e)
    listed = {item["subject"]: item for item in e2e.get("/api/incidents").json()["items"]}
    chain = listed["8.8.4.4"]
    assert chain["stages"] == ["recon", "access", "foothold"]
    assert chain["lane"] == "threat"
    assert chain["duplicates"] == 2
    assert listed["1.1.1.1"]["stages"] == ["recon"]
    assert listed["1.1.1.1"]["duplicates"] == 0
    assert chain["family_id"] is not None
    assert e2e.get("/api/threats/overview").json()["funnel"]["duplicates"] == 2


def test_an_incident_can_be_made_with_what_each_program_says_besides_the_basics(
    e2e: TestClient,
) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/incidents",
        json={
            "incidents": [
                {
                    "address": "8.8.4.4",
                    "programs": ["wazuh", "ntopng"],
                    "signals": 2,
                    "detailed": True,
                    "twin": "opnsense",
                },
                {
                    "address": "1.1.1.1",
                    "signals": 1,
                    "programs": ["opnsense"],
                    "detailed": True,
                    "wire": True,
                },
                {"address": "20.20.20.5", "signals": 1, "cve": "CVE-2021-44228"},
            ]
        },
    )

    assert made.json() == {"signals": 2 + 2 + 1 + 1, "incidents": 3}
    sign_in(e2e)
    listed = {item["subject"]: item["id"] for item in e2e.get("/api/incidents").json()["items"]}
    both = e2e.get(f"/api/incidents/{listed['8.8.4.4']}").json()
    by_source = {each["source"]: each for each in both["insights"]["programs"]}
    assert set(by_source) == {"wazuh", "ntopng", "opnsense"}
    assert both["insights"]["techniques"][0]["id"] == "T1110"
    # What the other program said of the same alert is a confirmation, not another alert.
    assert [each["signal"]["source"] for each in both["occurrences"]] == ["wazuh", "ntopng"]
    assert [one["source"] for one in both["occurrences"][0]["confirmations"]] == ["opnsense"]
    assert (
        e2e.get(f"/api/incidents/{listed['1.1.1.1']}").json()["insights"]["apps"][0]["value"]
        == "ssh"
    )
    named = e2e.get(f"/api/incidents/{listed['20.20.20.5']}").json()
    assert named["insights"] is None
    # The CVE the alert names is listed, as one NVD has not been asked about.
    assert [(each["id"], each["state"]) for each in named["vulnerabilities"]] == [
        ("CVE-2021-44228", "pending")
    ]
    assert both["vulnerabilities"] == []
    sent = e2e.get(f"/api/incidents/{listed['1.1.1.1']}").json()["wire"]
    assert sent["certificates"][0]["self_signed"] is True
    assert sent["requests"][0]["request_headers"][1]["hidden"] is True
    assert sent["lookups"][0]["name"] == "cloud.example.net"
    # What the firewall's packet said is there, but it read no certificate or request.
    assert both["wire"]["certificates"] == []


def test_events_can_be_made_to_order_for_the_logs(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    made = e2e.post(
        "/api/__test__/factories/events",
        json={
            "events": [
                {
                    "source": "wazuh",
                    "kind": "alert",
                    "severity": "high",
                    "summary": "sshd: authentication failed",
                    "signature": "Brute force on ssh",
                    "src_address": "93.184.216.34",
                    "src_port": 41000,
                    "dst_address": "192.168.1.20",
                    "dst_port": 22,
                    "protocol": "tcp",
                    "seconds_ago": 120,
                    "raw": {"rule": {"id": "5710"}},
                },
                {"summary": "Blocked tcp", "repeat": 3, "every_seconds": 10, "seconds_ago": 5},
            ]
        },
    )

    assert made.status_code == 201
    assert made.json() == {"events": 4}
    sign_in(e2e)
    page = e2e.get("/api/logs").json()
    assert [item["summary"] for item in page["items"]] == [
        "Blocked tcp",
        "Blocked tcp",
        "Blocked tcp",
        "sshd: authentication failed",
    ]
    attack = page["items"][-1]
    assert (attack["source"], attack["connection"], attack["severity"]) == (
        "wazuh",
        "indexer",
        "high",
    )
    assert e2e.get(f"/api/logs/{attack['cursor']}").json()["raw"] == {"rule": {"id": "5710"}}
    # The three of a run are as far apart as asked, the last of them as long ago as asked.
    times = [datetime.fromisoformat(item["at"]) for item in page["items"][:3]]
    assert (times[0] - times[1]).total_seconds() == 10
    assert (times[1] - times[2]).total_seconds() == 10
    assert page["summary"]["matched"] == 4


def test_verdicts_can_be_given_and_judge_the_incidents_there_are(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post(
        "/api/__test__/factories/incidents",
        json={"incidents": [{"address": "8.8.8.8"}, {"address": "1.1.1.1"}]},
    )

    made = e2e.post(
        "/api/__test__/factories/verdicts",
        json={
            "verdicts": [
                {"verdict": "not_suspicious", "address": "8.8.8.8", "note": "my scanner"},
                {"verdict": "threat", "source": "wazuh", "signature": "Brute force on ssh"},
            ]
        },
    )

    assert made.status_code == 201
    assert made.json() == {"verdicts": 2}
    sign_in(e2e)
    listed = e2e.get("/api/incidents").json()["items"]
    assert {item["subject"]: item["verdict"] for item in listed} == {
        "8.8.8.8": "threat",
        "1.1.1.1": "threat",
    }
    rules = e2e.get("/api/verdicts").json()["items"]
    assert [(rule["verdict"], rule["note"], rule["hits"]) for rule in rules] == [
        ("threat", None, 2),
        ("not_suspicious", "my scanner", 0),
    ]


def test_ai_calls_can_be_recorded_for_the_usage_page(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")

    made = e2e.post(
        "/api/__test__/factories/ai-calls",
        json={
            "calls": [
                {"about": "incident 3", "repeat": 3},
                {"purpose": "chat", "provider": "ollama", "model": "llama3", "cost_micros": 0},
                {"ok": False, "error": "It didn't answer in time.", "cost_micros": None},
            ]
        },
    )

    assert made.status_code == 201
    assert made.json() == {"calls": 5}
    sign_in(e2e)
    usage = e2e.get("/api/ai/usage?range=7d").json()
    assert usage["totals"]["calls"] == 5
    assert usage["totals"]["failed"] == 1
    assert usage["totals"]["unpriced"] == 1
    assert usage["totals"]["cost_micros"] == 4_500
    first = e2e.get("/api/ai/usage/calls?limit=1").json()["items"][0]
    detail = e2e.get(f"/api/ai/usage/calls/{first['id']}").json()
    assert "HOST_1" in detail["prompt"]


def test_an_empty_list_of_ai_calls_records_nothing(e2e: TestClient) -> None:
    made = e2e.post("/api/__test__/factories/ai-calls", json={"calls": []})

    assert made.json() == {"calls": 0}


def test_events_can_be_made_to_come_in_on_a_port(e2e: TestClient, session: Session) -> None:
    e2e.post("/api/__test__/database/clean")

    made = e2e.post(
        "/api/__test__/factories/events",
        json={"events": [{"iface": "igc0"}, {"iface": "igc1", "repeat": 2}, {}]},
    )

    assert made.json() == {"events": 4}
    ports = session.scalars(select(Event.iface).order_by(Event.id)).all()
    assert sorted(ports, key=str) == [None, "igc0", "igc1", "igc1"]


def test_feeds_can_be_made_and_placed_to_order(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")

    made = e2e.post(
        "/api/__test__/factories/feeds",
        json={
            "feeds": [
                {"native_name": "igc0", "interface": "Internet", "role": "internet"},
                {"integration": "ntopng", "native_name": "eth0", "interface": "Internet"},
                {"native_name": "igc1", "label": "LAN", "detail": "wired"},
                {"native_name": "lo0", "ignored": True},
                {"integration": "crowdsec"},
            ]
        },
    )

    assert made.status_code == 201
    assert made.json() == {"feeds": 5}
    sign_in(e2e)
    body = e2e.get("/api/interfaces").json()
    [internet] = body["interfaces"]
    assert (internet["name"], internet["role"], internet["position"]) == ("Internet", "internet", 0)
    assert [(f["integration"], f["connection"], f["native_name"]) for f in internet["feeds"]] == [
        ("ntopng", "api", "eth0"),
        ("opnsense", "api", "igc0"),
    ]
    assert [(f["integration"], f["connection"], f["native_name"]) for f in body["unplaced"]] == [
        ("crowdsec", "lapi", ""),
        ("opnsense", "api", "igc1"),
    ]
    assert [f["native_name"] for f in body["ignored"]] == ["lo0"]


def test_a_machine_made_for_the_assets_needs_the_key_it_is_known_by(e2e: TestClient) -> None:
    made = e2e.post("/api/__test__/factories/assets", json={"hosts": [{"key": ""}]})

    assert made.status_code == 422


def test_assets_can_be_made_listed_by_the_ways_and_at_the_times_given(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")

    request: dict[str, Any] = {
        "devices": [
            {
                "hostname": "laptop",
                "vendor": "Example Devices Inc.",
                "addresses": ["192.168.1.20"],
                "earlier": ["192.168.1.10"],
                "listed": [
                    {"minutes_ago": 2},
                    {"source": "opnsense", "via": "dhcp", "minutes_ago": 5},
                ],
                "first_seen_hours": 48,
            },
            {"mac": "02:aa:bb:cc:dd:ee", "listed": []},
            {},
        ],
        "hosts": [{"key": "002", "hostname": "web1", "address": "192.168.1.30"}],
    }
    made = e2e.post("/api/__test__/factories/assets", json=request)

    assert made.status_code == 201
    assert made.json() == {"devices": 3, "hosts": 1}
    sign_in(e2e)
    body = e2e.get("/api/assets").json()
    assert body["total"] == 4
    by_name = {item["name"]: item for item in body["items"]}
    laptop = by_name["laptop"]
    assert laptop["status"] == "online"
    assert laptop["addresses"] == ["192.168.1.20", "192.168.1.10"]
    assert [(item["source"], item["via"]) for item in laptop["listings"]] == [
        ("opnsense", "arp"),
        ("opnsense", "dhcp"),
    ]
    assert by_name["web1"]["kind"] == "host"
    # A device made with no listing was only ever listed once, long ago, the usual way.
    quiet = by_name["02:aa:bb:cc:dd:ee"]
    assert [(item["source"], item["via"]) for item in quiet["listings"]] == [("opnsense", "arp")]
    assert quiet["status"] == "away"


def test_traffic_can_be_made_for_a_host_and_is_only_stored_once(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    request: dict[str, Any] = {
        "hosts": [{"host": "192.168.1.20", "sent": [1000, 3000, 6000], "received": [500, 600]}]
    }

    made = e2e.post("/api/__test__/factories/traffic", json=request)
    again = e2e.post("/api/__test__/factories/traffic", json=request)

    assert made.status_code == 201
    assert made.json() == {"readings": 5}
    assert again.json() == {"readings": 0}


def test_traffic_needs_the_host_it_is_of(e2e: TestClient) -> None:
    made = e2e.post("/api/__test__/factories/traffic", json={"hosts": [{"host": ""}]})

    assert made.status_code == 422


def test_baselines_can_be_made_for_interfaces_and_places(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    request: dict[str, Any] = {
        "interfaces": [
            {"interface": "igc0", "megabytes": 100, "unusual_hours_ago": 3},
            {"interface": "igc1", "direction": "sent"},
        ],
        "places": [
            {"client": "192.168.1.20", "network": "198.51.100.0/24", "expected": True},
            {"client": "192.168.1.20", "network": "203.0.113.0/24", "port": 22, "hits": 1},
        ],
    }

    made = e2e.post("/api/__test__/factories/baselines", json=request)
    again = e2e.post("/api/__test__/factories/baselines", json=request)
    seen = e2e.get("/api/__test__/database/counts").json()

    assert made.status_code == 201
    assert made.json() == {"kept": 24 + 1 + 24 + 2}
    assert again.status_code == 201
    assert seen["known_destinations"] == 2
    assert seen["traffic_baselines"] == 48


def test_baselines_need_a_place_that_is_one(e2e: TestClient) -> None:
    made = e2e.post(
        "/api/__test__/factories/baselines", json={"places": [{"client": "", "network": "x"}]}
    )

    assert made.status_code == 422


def test_an_empty_list_of_incidents_stores_nothing(e2e: TestClient) -> None:
    made = e2e.post("/api/__test__/factories/incidents", json={"incidents": []})

    assert made.json() == {"signals": 0, "incidents": 0}


@pytest.mark.parametrize(
    "incident",
    [
        {"signals": 0},
        {"signals": 51},
        {"severity": "scary"},
        {"status": "ignored"},
        {"neighbours": 21},
        {"waves": 0},
        {"waves": 11},
        {"ports": [0]},
        {"ports": [65_536]},
        {"ports": list(range(1, 52))},
        {"twin": "x" * 33},
    ],
)
def test_an_incident_that_cannot_be_made_is_refused(
    e2e: TestClient, incident: dict[str, object]
) -> None:
    made = e2e.post("/api/__test__/factories/incidents", json={"incidents": [incident]})

    assert made.status_code == 422


def test_it_tells_the_destinations_of_the_incidents_there_are(
    e2e: TestClient, session: Session, settings: Settings
) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins",
        json={"kind": "discord", "webhook": f"{WEBHOOK_ID}/{WEBHOOK_TOKEN}"},
    ).json()
    session.commit()
    row = destinations.create(
        session,
        settings,
        "Security",
        f"https://discord.com/api/webhooks/{WEBHOOK_ID}/{WEBHOOK_TOKEN}",
        utcnow(),
    )
    row.mode = "custom"
    row.min_confidence = 0
    session.commit()
    e2e.post(
        "/api/__test__/factories/incidents",
        json={"incidents": [{"severity": "critical", "minutes_ago": 0, "signals": 3}]},
    )

    first = e2e.post("/api/__test__/notifier/run").json()
    second = e2e.post("/api/__test__/notifier/run").json()

    assert (first, second) == (
        {"sent": 1, "retrying": 0, "failed": 0},
        {"sent": 0, "retrying": 0, "failed": 0},
    )
    seen = e2e.get(f"/api/__test__/stand-ins/{started['id']}/requests").json()
    assert len(seen) == 1
    assert row.id


def test_autopilot_makes_a_pass_when_a_test_says(e2e: TestClient, session: Session) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post(
        "/api/__test__/factories/incidents",
        json={"incidents": [{"severity": "low", "idle_days": 5}]},
    )
    off = e2e.post("/api/__test__/autopilot/run").json()
    autopilot_settings.save(session, True, utcnow())
    session.commit()

    on = e2e.post("/api/__test__/autopilot/run").json()

    nothing = {"reviewed": 0, "cleared": 0, "closed": 0, "findings": 0}
    assert (off, on) == (nothing, {**nothing, "closed": 1})


def test_it_tells_of_a_threat_and_then_says_it_was_stood_down(
    e2e: TestClient, session: Session, settings: Settings
) -> None:
    started = e2e.post(
        "/api/__test__/stand-ins",
        json={"kind": "discord", "webhook": f"{WEBHOOK_ID}/{WEBHOOK_TOKEN}"},
    ).json()
    session.commit()
    destinations.create(
        session,
        settings,
        "Security",
        f"https://discord.com/api/webhooks/{WEBHOOK_ID}/{WEBHOOK_TOKEN}",
        utcnow(),
    )
    session.commit()
    e2e.post(
        "/api/__test__/factories/incidents",
        json={
            "incidents": [
                {"severity": "high", "minutes_ago": 0, "signals": 4, "scan": True, "exploit": True}
            ]
        },
    )

    first = e2e.post("/api/__test__/notifier/run").json()
    session.execute(update(Incident).values(verdict="not_suspicious"))
    session.commit()
    second = e2e.post("/api/__test__/notifier/run").json()

    assert (first, second) == (
        {"sent": 1, "retrying": 0, "failed": 0},
        {"sent": 1, "retrying": 0, "failed": 0},
    )
    posted, patched = e2e.get(f"/api/__test__/stand-ins/{started['id']}/requests").json()
    assert (posted["method"], patched["method"]) == ("POST", "PATCH")


def test_it_runs_the_agents_that_wait_and_says_what_answered_without_connecting_to_anything(
    e2e: TestClient, session: Session
) -> None:
    e2e.post("/api/__test__/factories/activity", json={"devices": 2})
    agent = Agent(name="Scanner", template="exposure_scanner", allow_active=True)
    session.add(agent)
    session.flush()
    waiting = agents_service.queue(session, agent, "manual", utcnow())
    session.commit()

    report = e2e.post("/api/__test__/agents/run", json={"open": ["192.168.1.10:23"]}).json()
    nothing = e2e.post("/api/__test__/agents/run", json={}).json()

    assert (report, nothing) == ({"ran": 1}, {"ran": 0})
    session.expire_all()
    done = session.get_one(AgentRun, waiting.id)
    assert done.status == "succeeded"
    assert [(item["severity"], item["title"]) for item in done.findings] == [
        ("critical", "Telnet is open on e2e-device-1 (192.168.1.10)")
    ]


def test_decisions_of_the_ai_can_be_made_and_count_as_their_review_says(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post(
        "/api/__test__/factories/incidents",
        json={
            "incidents": [{"address": "8.8.8.8"}, {"address": "1.1.1.1"}, {"address": "9.9.9.9"}]
        },
    )

    made = e2e.post(
        "/api/__test__/factories/decisions",
        json={
            "decisions": [
                {"address": "8.8.8.8", "ai_class": "noise", "review": "pending"},
                {
                    "address": "1.1.1.1",
                    "subject": "incident",
                    "ai_class": "probe",
                    "confidence": 77,
                    "review": "agreed",
                    "headline": "A scan.",
                },
                {"address": "203.0.113.99"},
            ]
        },
    )

    assert made.status_code == 201
    assert made.json() == {"decisions": 2}
    sign_in(e2e)
    waiting = e2e.get("/api/review").json()
    assert [
        (item["subject"], item["title"] != "", item["review"]) for item in waiting["items"]
    ] == [("family", True, "pending")]
    answered = e2e.get("/api/review", params={"state": "answered"}).json()["items"]
    assert [(item["subject"], item["confidence"], item["why"]) for item in answered] == [
        ("incident", 77, "A scan.")
    ]
    standing = e2e.get("/api/review").json()["standing"]
    assert (standing["agreed"], standing["disagreed"]) == (1, 0)
    by_address = {item["subject"]: item["ai"] for item in e2e.get("/api/incidents").json()["items"]}
    assert by_address["1.1.1.1"] == {"classification": "probe", "confidence": 77}
    assert by_address["8.8.8.8"] is None


def test_the_ai_can_be_made_to_say_an_incident_it_read_is_nothing_and_to_have_cleared_one(
    e2e: TestClient,
) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post(
        "/api/__test__/factories/incidents",
        json={"incidents": [{"address": "8.8.8.8", "severity": "medium", "signals": 2}]},
    )
    e2e.post(
        "/api/__test__/factories/decisions",
        json={
            "decisions": [
                {
                    "address": "8.8.8.8",
                    "subject": "incident",
                    "ai_class": "noise",
                    "confidence": 92,
                    "verdict": "low_priority",
                    "headline": "Background noise.",
                }
            ]
        },
    )

    sign_in(e2e)
    [item] = e2e.get("/api/ai/cleared").json()["items"]

    assert (item["kind"], item["verdict"], item["reason"], item["confidence"]) == (
        "waiting",
        "low_priority",
        "Background noise.",
        92,
    )


def test_a_verdict_the_ai_gave_can_be_made_to_say_which_incident_it_read(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post("/api/__test__/factories/incidents", json={"incidents": [{"address": "8.8.8.8"}]})
    e2e.post(
        "/api/__test__/factories/verdicts",
        json={
            "verdicts": [
                {
                    "verdict": "not_suspicious",
                    "address": "8.8.8.8",
                    "by_ai": True,
                    "incident": "8.8.8.8",
                },
                {"verdict": "low_priority", "address": "9.9.9.9", "by_ai": True},
                {"verdict": "threat", "address": "7.7.7.7", "incident": "8.8.8.8"},
            ]
        },
    )

    sign_in(e2e)
    items = e2e.get("/api/ai/cleared", params={"state": "cleared"}).json()["items"]

    assert sorted((item["incident"] is not None) for item in items) == [False, True]


def test_a_decision_of_a_kind_that_was_disagreed_with_is_on_record_as_an_answer(
    e2e: TestClient,
) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post("/api/__test__/factories/incidents", json={"incidents": [{"address": "8.8.8.8"}]})

    e2e.post(
        "/api/__test__/factories/decisions",
        json={"decisions": [{"address": "8.8.8.8", "ai_class": "attack", "review": "disagreed"}]},
    )

    sign_in(e2e)
    page = e2e.get("/api/review", params={"state": "answered"}).json()
    assert [(item["subject"], item["review"]) for item in page["items"]] == [
        ("family", "disagreed")
    ]
    assert (page["standing"]["agreed"], page["standing"]["disagreed"]) == (0, 1)


def test_a_kind_can_be_made_to_have_changed_since_the_ai_judged_it(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post(
        "/api/__test__/factories/incidents",
        json={"incidents": [{"address": "8.8.8.8"}]},
    )

    e2e.post(
        "/api/__test__/factories/decisions",
        json={"decisions": [{"address": "8.8.8.8", "review": "auto", "changed": True}]},
    )

    sign_in(e2e)
    [kind] = e2e.get("/api/threats/families").json()["items"]
    assert kind["changed_at"] is not None
    assert any("destination ports it did not before" in line for line in kind["changes"])


def test_how_much_of_what_the_ai_decides_waits_can_be_set(e2e: TestClient) -> None:
    e2e.post("/api/__test__/database/clean")

    made = e2e.post(
        "/api/__test__/factories/review-settings",
        json={"mode": "uncertain", "auto_from": 90, "learn": False},
    )
    again = e2e.post("/api/__test__/factories/review-settings", json={"mode": "auto"})

    assert made.status_code == 201
    assert made.json() == {"mode": "uncertain", "auto_from": 90, "learn": False}
    assert again.json() == {"mode": "auto", "auto_from": 85, "learn": True}
    sign_in(e2e)
    assert e2e.get("/api/review/settings").json()["mode"] == "auto"


class TestTheAssistantInTheChatThatWalksThrough:
    """What the stand-in for the AI says to a request to go through the incidents."""

    SHOWN = '<data label="unclassified incidents">[incident 4] [incident 7] [incident 4]</data>'

    def test_a_request_that_is_not_one_is_left_to_the_rest(self) -> None:
        assert stand_in_module.answer_to_a_walkthrough_in_the_chat("", "what needs me?") is None

    def test_it_looks_up_a_batch_of_two_first(self) -> None:
        said = json.loads(
            stand_in_module.answer_to_a_walkthrough_in_the_chat("", "walk me through them") or ""
        )

        assert (said["lookups"][0]["tool"], said["lookups"][0]["limit"]) == (
            "unclassified_incidents",
            2,
        )

    def test_it_says_when_nothing_is_waiting(self) -> None:
        said = json.loads(
            stand_in_module.answer_to_a_walkthrough_in_the_chat(
                '<data label="unclassified incidents">none</data>', "show me the next five"
            )
            or ""
        )

        assert said["answer"] == "Nothing is waiting."
        assert said["actions"] == []

    def test_the_first_gets_a_verdict_and_the_second_is_dismissed(self) -> None:
        said = json.loads(
            stand_in_module.answer_to_a_walkthrough_in_the_chat(self.SHOWN, "walk me through") or ""
        )

        verdict, status = said["actions"]
        assert (verdict["kind"], verdict["target"], verdict["value"]) == (
            "verdict",
            "incident 4",
            "not_suspicious",
        )
        assert (status["kind"], status["target"], status["value"]) == (
            "status",
            "incident 7",
            "dismissed",
        )
        assert said["cites"] == ["incident 4", "incident 7"]

    def test_with_one_waiting_only_the_verdict_is_suggested(self) -> None:
        said = json.loads(
            stand_in_module.answer_to_a_walkthrough_in_the_chat(
                '<data label="unclassified incidents">[incident 9]</data>', "walk me through"
            )
            or ""
        )

        assert [action["kind"] for action in said["actions"]] == ["verdict"]

    def test_the_chat_answers_a_request_to_walk_through_with_it(self) -> None:
        asked: dict[str, Any] = {
            "output_config": {"format": {"schema": {"properties": {"lookups": {}}}}},
            "messages": [{"content": "The owner asks: Walk me through the new incidents"}],
        }

        said = json.loads(stand_in_module._answer_of_the_assistant(asked) or "")  # pyright: ignore[reportPrivateUsage]

        assert said["lookups"][0]["tool"] == "unclassified_incidents"


class TestTheModelOfAnAgent:
    """What the stand-in for an agent's model reports, by what its request asks for."""

    @staticmethod
    def asked(*properties: str, prompt: str = "[incident 4] needs a look") -> dict[str, object]:
        return {
            "output_config": {
                "format": {
                    "schema": {"properties": {name: {} for name in ("findings", *properties)}}
                }
            },
            "messages": [{"content": prompt}],
        }

    def test_a_request_that_is_not_for_a_report_is_left_to_the_rest(self) -> None:
        assert stand_in_module._answer_of_an_agent({}) is None  # pyright: ignore[reportPrivateUsage]

    def test_it_reports_the_incident_it_was_shown_and_hands_off_or_plans_only_when_asked(
        self,
    ) -> None:
        plain = json.loads(
            stand_in_module._answer_of_an_agent(self.asked()) or ""  # pyright: ignore[reportPrivateUsage]
        )
        both = json.loads(
            stand_in_module._answer_of_an_agent(self.asked("handoffs", "plan")) or ""  # pyright: ignore[reportPrivateUsage]
        )

        assert plain["findings"][0]["cites"] == ["incident 4"]
        assert "handoffs" not in plain
        assert "plan" not in plain
        assert both["handoffs"] == [
            {
                "kind": "incident_investigator",
                "subject": "incident 4",
                "reason": "It reached a device that answered, which needs a closer look.",
            }
        ]
        assert both["plan"][0]["cites"] == ["incident 4"]

    def test_with_no_incident_shown_it_has_nothing_to_report_or_to_ask(self) -> None:
        said = json.loads(
            stand_in_module._answer_of_an_agent(  # pyright: ignore[reportPrivateUsage]
                self.asked("handoffs", "plan", prompt="Nothing is open.")
            )
            or ""
        )

        assert (said["findings"], said["handoffs"], said["plan"]) == ([], [], [])


class TestTheAssistantInTheChatThatChangesIncidents:
    """What the stand-in for the AI says to a request to change incidents."""

    SHOWN = '<data label="open incidents">[incident 4] [incident 7] [incident 4]</data>'

    def test_a_request_that_is_not_one_is_left_to_the_rest(self) -> None:
        assert (
            stand_in_module.answer_to_a_change_in_the_chat("", "what needs my attention?") is None
        )

    def test_it_looks_at_the_open_incidents_first(self) -> None:
        said = json.loads(
            stand_in_module.answer_to_a_change_in_the_chat("", "dismiss the noise") or ""
        )

        assert said["lookups"][0]["tool"] == "open_incidents"
        assert said["answer"] == ""

    def test_it_says_when_nothing_is_open(self) -> None:
        said = json.loads(
            stand_in_module.answer_to_a_change_in_the_chat(
                '<data label="open incidents">none</data>', "dismiss it"
            )
            or ""
        )

        assert said["answer"] == "There is nothing open."
        assert said["actions"] == []

    def test_to_dismiss_is_one_suggestion_that_names_the_others(self) -> None:
        said = json.loads(
            stand_in_module.answer_to_a_change_in_the_chat(self.SHOWN, "dismiss the noise") or ""
        )

        assert said["actions"] == [
            {
                "kind": "status",
                "target": "incident 4",
                "value": "dismissed",
                "note": None,
                "also": ["incident 7"],
            }
        ]
        assert said["cites"] == ["incident 4"]

    def test_a_printer_is_a_verdict_on_the_first_with_why(self) -> None:
        said = json.loads(
            stand_in_module.answer_to_a_change_in_the_chat(self.SHOWN, "that is my printer") or ""
        )

        (action,) = said["actions"]
        assert (action["kind"], action["target"], action["value"]) == (
            "verdict",
            "incident 4",
            "not_suspicious",
        )
        assert action["note"] == "Your printer, which does this every day."
        assert action["also"] == []


def test_scanners_can_be_set_up_and_the_incidents_of_a_known_one_are_flagged(
    e2e: TestClient,
) -> None:
    e2e.post("/api/__test__/database/clean")
    e2e.post(
        "/api/__test__/factories/incidents",
        json={
            "incidents": [
                {"address": "8.8.8.8", "severity": "medium", "signals": 2, "scan": True},
                {"address": "1.1.1.1", "severity": "medium", "signals": 2, "scan": True},
            ]
        },
    )

    made = e2e.post(
        "/api/__test__/factories/scanners",
        json={
            "scanners": [
                {"address": "8.8.8.8"},
                {"address": "9.9.9.9", "status": "turned", "escalations": 2, "owner_call": "loud"},
            ]
        },
    )

    assert made.status_code == 201
    assert made.json() == {"scanners": 2}
    sign_in(e2e)
    page = e2e.get("/api/probes").json()
    assert sorted((item["address"], item["status"]) for item in page["items"]) == [
        ("8.8.8.8", "scanner"),
        ("9.9.9.9", "turned"),
    ]
    assert page["counts"] == {"watching": 0, "scanner": 1, "turned": 1, "loud": 0}
    natures = {
        item["subject"]: item["nature"] for item in e2e.get("/api/incidents").json()["items"]
    }
    assert natures["8.8.8.8"] == "scanner"
    # Unknown as a scanner, but all it did was knock.
    assert natures["1.1.1.1"] == "knocking"
