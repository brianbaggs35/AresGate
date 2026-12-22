import asyncio
import runpy
from collections.abc import Callable, Coroutine
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from app import config, db, wakeups, worker
from app.ai.gateway import Context
from app.config import Settings
from app.integrations import netguard
from app.models import CollectorHealth, IntegrationConnection, WorkerBeat
from app.secret_key import SecretKeyError
from tests.helpers import TEST_DATABASE_URL, TEST_SECRET_KEY


@pytest.fixture
def worker_database(engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    """Points the worker at the test database."""
    monkeypatch.setattr(
        worker, "get_sessionmaker", lambda: sessionmaker(bind=engine, expire_on_commit=False)
    )


def test_in_the_tests_the_worker_says_it_is_alive_and_collects_nothing(
    session: Session, settings: Settings, worker_database: None
) -> None:
    session.add(
        IntegrationConnection(
            integration="ntopng",
            connection="api",
            base_url="http://192.168.1.2:3000",
            tls_mode="system",
            options={},
            disabled_modules=[],
        )
    )
    session.commit()

    asyncio.run(worker.build(settings).tick())

    assert session.scalar(select(WorkerBeat)) is not None
    assert session.scalars(select(CollectorHealth)).all() == []


def test_a_real_install_collects(
    session: Session, settings: Settings, worker_database: None
) -> None:
    session.add(
        IntegrationConnection(
            integration="ntopng",
            connection="api",
            base_url="http://192.168.1.2:3000",
            tls_mode="system",
            options={},
            disabled_modules=[],
        )
    )
    session.commit()
    production = settings.model_copy(update={"environment": "production"})

    asyncio.run(worker.build(production).tick())

    assert session.scalar(select(WorkerBeat)) is not None
    assert sorted(row.collector for row in session.scalars(select(CollectorHealth))) == [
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


def test_turned_off_it_does_not_collect(
    session: Session, settings: Settings, worker_database: None
) -> None:
    session.add(
        IntegrationConnection(
            integration="ntopng",
            connection="api",
            base_url="http://192.168.1.2:3000",
            tls_mode="system",
            options={},
            disabled_modules=[],
        )
    )
    session.commit()
    off = settings.model_copy(update={"environment": "production", "collectors_enabled": False})

    asyncio.run(worker.build(off).tick())

    assert session.scalar(select(WorkerBeat)) is not None
    assert session.scalars(select(CollectorHealth)).all() == []


@pytest.mark.parametrize(
    ("changes", "collects"),
    [
        ({"environment": "production"}, True),
        ({"environment": "production", "collectors_enabled": False}, False),
        ({"environment": "test"}, False),
    ],
    ids=["a real install", "turned off", "the tests"],
)
def test_it_collects_on_a_real_install_unless_it_is_turned_off(
    settings: Settings, changes: dict[str, object], collects: bool
) -> None:
    assert worker.collecting(settings.model_copy(update=changes)) is collects


class TestServing:
    def test_it_collects_files_incidents_and_has_them_read_side_by_side(
        self, settings: Settings, worker_database: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        started: list[str] = []

        class Collecting:
            async def run(self) -> None:
                started.append("collectors")

        heard: list[wakeups.Wakeups] = []

        async def listen(settings: Settings, wake: wakeups.Wakeups) -> None:
            assert settings.environment == "production"
            heard.append(wake)
            started.append("listening")

        async def file_incidents(
            new_session: Callable[[], Session], *, enabled: bool, wake: wakeups.Signal
        ) -> None:
            assert callable(new_session)
            assert wake is heard[0].events
            started.append(f"incidents, enabled: {enabled}")

        async def read_incidents(
            new_session: Callable[[], Session], context: Context, *, enabled: bool
        ) -> None:
            assert callable(new_session)
            assert context.settings.environment == "production"
            started.append(f"AI, enabled: {enabled}")

        def collecting(_: Settings) -> Collecting:
            return Collecting()

        async def run_agents(
            new_session: Callable[[], Session],
            context: Context,
            *,
            enabled: bool,
            wake: wakeups.Signal,
        ) -> None:
            assert callable(new_session)
            assert wake is heard[0].agent_runs
            assert context.settings.environment == "production"
            started.append(f"agents, enabled: {enabled}")

        async def tell_destinations(
            settings: Settings,
            new_session: Callable[[], Session],
            recorder: object,
            policy: object,
            *,
            enabled: bool,
            wake: wakeups.Signal,
        ) -> None:
            assert callable(new_session)
            assert wake is heard[0].incidents
            assert settings.environment == "production"
            assert callable(recorder)
            assert policy is netguard.PUBLIC_INTERNET
            started.append(f"alerts, enabled: {enabled}")

        async def look_up_reports(
            new_session: Callable[[], Session],
            settings: Settings,
            recorder: object,
            *,
            enabled: bool,
        ) -> None:
            assert callable(new_session)
            assert callable(recorder)
            started.append(f"VirusTotal, enabled: {enabled}")

        async def identify_devices(
            new_session: Callable[[], Session],
            settings: Settings,
            recorder: object,
            *,
            enabled: bool,
        ) -> None:
            assert callable(new_session)
            assert callable(recorder)
            started.append(f"Fingerbank, enabled: {enabled}")

        async def catch_packets(
            new_session: Callable[[], Session],
            settings: Settings,
            recorder: object,
            *,
            enabled: bool,
        ) -> None:
            assert callable(new_session)
            assert callable(recorder)
            started.append(f"packets, enabled: {enabled}")

        async def pilot_itself(new_session: Callable[[], Session], *, enabled: bool) -> None:
            assert callable(new_session)
            started.append(f"autopilot, enabled: {enabled}")

        async def look_up_cves(
            new_session: Callable[[], Session],
            settings: Settings,
            recorder: object,
            *,
            enabled: bool,
        ) -> None:
            assert callable(new_session)
            assert callable(recorder)
            started.append(f"NVD, enabled: {enabled}")

        async def learn_baselines(
            new_session: Callable[[], Session], settings: Settings, *, enabled: bool
        ) -> None:
            assert callable(new_session)
            assert settings.environment == "production"
            started.append(f"baselines, enabled: {enabled}")

        monkeypatch.setattr(worker, "build", collecting)
        monkeypatch.setattr(worker.wakeups, "listen", listen)
        monkeypatch.setattr(worker.baselines, "run", learn_baselines)
        monkeypatch.setattr(worker.fingerbank, "run", identify_devices)
        monkeypatch.setattr(worker.nvd, "run", look_up_cves)
        monkeypatch.setattr(worker.packets, "run", catch_packets)
        monkeypatch.setattr(worker.autopilot, "run", pilot_itself)
        monkeypatch.setattr(worker.incidents, "run", file_incidents)
        monkeypatch.setattr(worker.ai, "run", read_incidents)
        monkeypatch.setattr(worker.agents, "run", run_agents)
        monkeypatch.setattr(worker.intel, "run", look_up_reports)
        monkeypatch.setattr(worker.notify, "run", tell_destinations)
        production = settings.model_copy(update={"environment": "production"})

        asyncio.run(worker.serve(production))

        assert sorted(started) == [
            "AI, enabled: True",
            "Fingerbank, enabled: True",
            "NVD, enabled: True",
            "VirusTotal, enabled: True",
            "agents, enabled: True",
            "alerts, enabled: True",
            "autopilot, enabled: True",
            "baselines, enabled: True",
            "collectors",
            "incidents, enabled: True",
            "listening",
            "packets, enabled: True",
        ]

    def test_where_it_collects_nothing_it_listens_for_nothing(
        self, settings: Settings, worker_database: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listening: list[str] = []

        async def listen(*_: object, **__: object) -> None:
            listening.append("listening")

        class Collecting:
            async def run(self) -> None:
                return None

        async def idle(*_: object, **__: object) -> None:
            return None

        def collecting(_: Settings) -> Collecting:
            return Collecting()

        monkeypatch.setattr(worker, "build", collecting)
        monkeypatch.setattr(worker.wakeups, "listen", listen)
        for loop in (
            worker.fingerbank,
            worker.packets,
            worker.nvd,
            worker.incidents,
            worker.baselines,
            worker.ai,
            worker.agents,
            worker.intel,
            worker.notify,
            worker.autopilot,
        ):
            monkeypatch.setattr(loop, "run", idle)

        asyncio.run(worker.serve(settings))

        assert listening == []

    def test_it_does_not_learn_baselines_when_they_are_turned_off(
        self, settings: Settings, worker_database: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        learning: list[bool] = []

        class Collecting:
            async def run(self) -> None:
                return None

        async def listen(*_: object, **__: object) -> None:
            return None

        async def learn(*_: object, enabled: bool, **__: object) -> None:
            learning.append(enabled)

        def collecting(_: Settings) -> Collecting:
            return Collecting()

        async def idle(*_: object, **__: object) -> None:
            return None

        monkeypatch.setattr(worker, "build", collecting)
        monkeypatch.setattr(worker.wakeups, "listen", listen)
        for loop in (
            worker.fingerbank,
            worker.packets,
            worker.nvd,
            worker.incidents,
            worker.ai,
            worker.agents,
            worker.intel,
            worker.notify,
            worker.autopilot,
        ):
            monkeypatch.setattr(loop, "run", idle)
        monkeypatch.setattr(worker.baselines, "run", learn)
        production = settings.model_copy(
            update={"environment": "production", "baselines_enabled": False}
        )

        asyncio.run(worker.serve(production))

        assert learning == [False]

    def test_one_that_stops_takes_the_other_with_it(
        self, settings: Settings, worker_database: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cancelled: list[str] = []

        class Failing:
            async def run(self) -> None:
                raise RuntimeError("the scheduler fell over")

        def waiting(name: str) -> Callable[..., Coroutine[Any, Any, None]]:
            async def wait_forever(*_: object, **__: object) -> None:
                try:
                    await asyncio.sleep(3600)
                except asyncio.CancelledError:
                    cancelled.append(name)
                    raise

            return wait_forever

        def failing(_: Settings) -> Failing:
            return Failing()

        monkeypatch.setattr(worker, "build", failing)
        monkeypatch.setattr(worker.fingerbank, "run", waiting("Fingerbank"))
        monkeypatch.setattr(worker.nvd, "run", waiting("NVD"))
        monkeypatch.setattr(worker.packets, "run", waiting("packets"))
        monkeypatch.setattr(worker.incidents, "run", waiting("incidents"))
        monkeypatch.setattr(worker.baselines, "run", waiting("baselines"))
        monkeypatch.setattr(worker.ai, "run", waiting("AI"))
        monkeypatch.setattr(worker.agents, "run", waiting("agents"))
        monkeypatch.setattr(worker.intel, "run", waiting("VirusTotal"))
        monkeypatch.setattr(worker.notify, "run", waiting("alerts"))
        monkeypatch.setattr(worker.autopilot, "run", waiting("autopilot"))

        serving = worker.serve(settings)

        with pytest.raises(ExceptionGroup) as raised:
            asyncio.run(serving)

        assert raised.group_contains(RuntimeError, match="fell over")
        assert sorted(cancelled) == [
            "AI",
            "Fingerbank",
            "NVD",
            "VirusTotal",
            "agents",
            "alerts",
            "autopilot",
            "baselines",
            "incidents",
            "packets",
        ]


@pytest.mark.filterwarnings("ignore:.*found in sys.modules:RuntimeWarning")
def test_it_runs_as_a_module(
    monkeypatch: pytest.MonkeyPatch, untouched_logging: None, engine: Engine
) -> None:
    ran: list[str] = []

    def run(coroutine: Coroutine[Any, Any, None]) -> None:
        # What `asyncio.run` would run for as long as the worker lives.
        ran.append(coroutine.__qualname__)
        coroutine.close()

    for name, value in {
        "ARESGATE_ENVIRONMENT": "test",
        "ARESGATE_DATABASE_URL": TEST_DATABASE_URL,
        "ARESGATE_SECRET_KEY": TEST_SECRET_KEY,
    }.items():
        monkeypatch.setenv(name, value)
    config.get_settings.cache_clear()
    db.get_engine.cache_clear()
    db.get_sessionmaker.cache_clear()
    monkeypatch.setattr(asyncio, "run", run)
    try:
        runpy.run_module("app.worker", run_name="__main__")
    finally:
        config.get_settings.cache_clear()
        db.get_engine.cache_clear()
        db.get_sessionmaker.cache_clear()

    assert ran == ["serve"]


def test_main_needs_a_usable_secret_key(
    monkeypatch: pytest.MonkeyPatch, untouched_logging: None
) -> None:
    short = Settings(environment="test", secret_key=SecretStr("too short"))
    monkeypatch.setattr(worker, "get_settings", lambda: short)

    with pytest.raises(SecretKeyError, match="at least 32"):
        worker.main()
