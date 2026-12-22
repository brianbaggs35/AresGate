"""The worker's Autopilot loop: a pass every minute while the switch is on."""

import asyncio
import logging
from collections.abc import Callable
from datetime import timedelta
from typing import Final

from sqlalchemy.orm import Session

from app import wakeups
from app.autopilot import pilot
from app.models.base import utcnow

logger = logging.getLogger(__name__)

INTERVAL: Final = timedelta(minutes=1)


def run_once(new_session: Callable[[], Session]) -> pilot.Result:
    """One pass, saved."""
    with new_session() as db:
        result = pilot.pass_once(db, utcnow())
        if result.changed:
            wakeups.notify(db, wakeups.INCIDENTS)
        db.commit()
    if result.changed:
        logger.info(
            "Autopilot accepted %d decisions, cleared %d false positives, closed %d incidents "
            "and settled %d findings",
            result.reviewed,
            result.cleared,
            result.closed,
            result.findings,
        )
    return result


async def run(
    new_session: Callable[[], Session],
    *,
    enabled: bool = True,
    interval: timedelta = INTERVAL,
) -> None:
    """Looks, waits and looks again until cancelled. A failure is logged and tried again next
    time, because it must never stop the worker."""
    while True:
        if enabled:
            try:
                await asyncio.to_thread(run_once, new_session)
            except Exception:
                logger.exception("Autopilot couldn't finish its pass")
        await asyncio.sleep(interval.total_seconds())
