"""How long what the integrations report is kept, for each source, and removing what is past it.

A source keeps its rows for the days set for it, or else for the default the table's setting
gives. Removing them is done in two ways: a week that ended before even the longest retention
period began is dropped whole, and the rest is deleted by source and time. A past week left with
nothing after that is dropped too."""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, and_, delete, func, or_, select
from sqlalchemy.orm import Session
from sqlalchemy.sql.expression import SQLColumnExpression

from app import retention_policy
from app.config import Settings
from app.models import Base, SourceRetention
from app.partitions import Weekly

MIN_DAYS = 1
MAX_DAYS = 3650
# What "forever" is, for the days a source keeps its rows: a hundred years.
FOREVER_DAYS = 36500


@dataclass(frozen=True)
class Retention:
    """How many days each source keeps its rows."""

    default: int
    # The sources that have a setting of their own.
    own: Mapping[str, int]

    def days(self, source: str) -> int:
        return self.own.get(source, self.default)

    @property
    def longest(self) -> int:
        return max([self.default, *self.own.values()])


@dataclass(frozen=True)
class Stored:
    """What is kept of one source's rows."""

    # None when they were not counted.
    rows: int | None
    oldest: datetime | None


@dataclass(frozen=True)
class Purged:
    deleted: int
    partitions_dropped: int


@dataclass(frozen=True)
class Retained:
    """A table in weekly partitions whose rows each source keeps for its own number of days."""

    weeks: Weekly
    model: type[Base]
    # The columns that say when a row is from and which source reported it.
    time: SQLColumnExpression[datetime]
    source: SQLColumnExpression[str]
    # The table of the sources that keep theirs for a time of their own, and the default for the
    # rest.
    policy: type[SourceRetention]
    default_days: Callable[[Settings], int]
    # Run once the expired rows are gone, still under the lock and before the commit, by a table
    # with something that outlives its rows.
    tidy: Callable[[Session], None] | None = None

    def load(self, db: Session, settings: Settings) -> Retention:
        """How long each source keeps its rows: as its own setting says, else the default of the
        table's setting, or of the Retention page where the owner manages retention there. Where
        they keep everything forever, so does every source, whatever it was set to."""
        chosen = retention_policy.load(db)
        if chosen.managed and chosen.keep_forever:
            return Retention(FOREVER_DAYS, {})
        own = {row.source: row.days for row in db.scalars(select(self.policy))}
        return Retention(self.default_days(chosen.apply(settings)), own)

    def set_days(self, db: Session, source: str, days: int | None) -> None:
        """Keeps a source's rows for this many days, or for the default again when ``days`` is
        None. The caller commits."""
        row = db.get(self.policy, source)
        if days is None:
            if row is not None:
                db.delete(row)
        elif row is None:
            db.add(self.policy(source=source, days=days))
        else:
            row.days = days

    def stored(self, db: Session, source: str | None = None) -> dict[str, Stored]:
        """How many rows each source has, or the one named, and when the oldest is from. This
        reads every row that is counted."""
        counted = select(self.source, func.count(), func.min(self.time)).group_by(self.source)
        if source is not None:
            counted = counted.where(self.source == source)
        return {name: Stored(count, oldest) for name, count, oldest in db.execute(counted)}

    def oldest(self, db: Session, sources: Iterable[str]) -> dict[str, Stored]:
        """When the oldest row of each of these sources is from, without counting any: the index
        on the source and the time answers each at once, however many rows there are."""
        found: dict[str, Stored] = {}
        for source in sources:
            oldest = db.scalar(select(func.min(self.time)).where(self.source == source))
            if oldest is not None:
                found[source] = Stored(None, oldest)
        return found

    def purge_expired(self, db: Session, settings: Settings, now: datetime) -> Purged:
        """Removes the rows past their retention period. Commits."""
        retention = self.load(db, settings)
        self.weeks.lock(db)
        dropped = 0
        # Every row in a week that ended before the longest period began is past its own.
        over = now - timedelta(days=retention.longest)
        for partition in self.weeks.existing(db):
            if partition.end <= over:
                self.weeks.drop(db, partition)
                dropped += 1
        deleted = (
            db.connection()
            .execute(delete(self.model).where(self._expired(retention, now)))
            .rowcount
        )
        # A week in the past that the delete emptied has no use, and is made again if a row of
        # that week turns up.
        for partition in self.weeks.existing(db):
            if partition.end <= now and not self.weeks.has_rows(db, partition):
                self.weeks.drop(db, partition)
                dropped += 1
        if self.tidy is not None:
            self.tidy(db)
        db.commit()
        return Purged(deleted, dropped)

    def _expired(self, retention: Retention, now: datetime) -> ColumnElement[bool]:
        """Rows older than their source keeps them."""
        others = self.time < now - timedelta(days=retention.default)
        if retention.own:
            others = and_(self.source.not_in(retention.own), others)
        return or_(
            others,
            *(
                and_(self.source == source, self.time < now - timedelta(days=days))
                for source, days in retention.own.items()
            ),
        )
