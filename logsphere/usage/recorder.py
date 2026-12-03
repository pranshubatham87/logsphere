"""SqlUsageRecorder: the UsageRecorder port on the metadata database.

Guarantees
----------
* Idempotent per (project_id, batch_id). The dedupe row and the counter update are
  written in ONE transaction, so a batch is either counted and remembered, or neither.
  Redelivery after a crash, a lost reply or a timeout never counts twice, and a
  concurrent duplicate from another recorder instance blocks on the same primary key.
* Counters are changed with one atomic ``INSERT ... ON CONFLICT DO UPDATE SET
  events = events + excluded.events``, never read-modify-write, so concurrent recorders
  (other Database instances, other processes, PostgreSQL READ COMMITTED) lose nothing.
  SQLite serializes writers with BEGIN IMMEDIATE (see Database.transaction).
* Bounded work: one call writes at most 2 rows (plus a bounded cleanup of at most
  ``cleanup_batch`` dedupe rows, at most once per ``cleanup_interval_seconds``).
* The dedupe window is ``dedupe_retention_seconds`` (default 7 days) counted from the
  time of recording. A redelivery of a batch later than that would be counted again; the
  broker redelivers within minutes, so this is a documented, deliberate limit.
* A project that does not exist (foreign key violation) is not an outage: the call is a
  no-op and returns, because retrying cannot succeed.
* Raises Unavailable when the database cannot be reached (Database translates errors).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import delete, select, tuple_
from sqlalchemy.dialects import postgresql, sqlite

from logsphere.contracts.errors import Conflict
from logsphere.control_plane.db import Database
from logsphere.usage.tables import MAX_BATCH_ID_LENGTH, UsageBatch, UsageHourly

logger = structlog.get_logger("logsphere.usage")


def hour_of(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        raise ValueError("timestamps must be timezone aware")
    return moment.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class SqlUsageRecorder:
    def __init__(
        self,
        db: Database,
        *,
        dedupe_retention_seconds: float = 7 * 86_400,
        cleanup_batch: int = 500,
        cleanup_interval_seconds: float = 60.0,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if dedupe_retention_seconds <= 0 or cleanup_batch < 1 or cleanup_interval_seconds < 0:
            raise ValueError("invalid usage recorder limits")
        self._db = db
        self._retention = timedelta(seconds=dedupe_retention_seconds)
        self._cleanup_batch = cleanup_batch
        self._cleanup_interval = cleanup_interval_seconds
        self._clock = clock
        self._monotonic = monotonic
        self._next_cleanup = 0.0
        self._cleaning = False

    def _insert(self, model: Any):
        # Both dialects offer the same ON CONFLICT API; PostgreSQL is unverified here.
        module = sqlite if self._db.is_sqlite else postgresql
        return module.insert(model)

    async def record_batch(
        self,
        *,
        tenant_id: UUID,
        project_id: UUID,
        batch_id: str,
        events: int,
        byte_count: int,
        at: datetime,
    ) -> None:
        if events < 0 or byte_count < 0:
            raise ValueError("counts must not be negative")
        if not batch_id or len(batch_id) > MAX_BATCH_ID_LENGTH:
            raise ValueError("invalid batch id")
        hour = hour_of(at)
        if events == 0 and byte_count == 0:
            return
        try:
            await self._record(project_id, batch_id, hour, events, byte_count)
        except Conflict:
            # The only constraint that can fail is the project foreign key.
            logger.warning("usage_unknown_project_ignored")
            return
        await self._maybe_cleanup()

    async def _record(
        self, project_id: UUID, batch_id: str, hour: datetime, events: int, byte_count: int
    ) -> bool:
        """True when the batch was counted now, False when it had been counted before."""
        async with self._db.transaction() as session:
            seen = await session.execute(
                self._insert(UsageBatch)
                .values(project_id=project_id, batch_id=batch_id, recorded_at=self._clock())
                .on_conflict_do_nothing(index_elements=["project_id", "batch_id"])
            )
            if seen.rowcount == 0:
                return False  # already counted; nothing else is written
            insert = self._insert(UsageHourly).values(
                project_id=project_id, hour_start=hour, events=events, bytes=byte_count
            )
            await session.execute(
                insert.on_conflict_do_update(
                    index_elements=["project_id", "hour_start"],
                    set_={
                        "events": UsageHourly.events + insert.excluded.events,
                        "bytes": UsageHourly.bytes + insert.excluded.bytes,
                    },
                )
            )
            return True

    async def _maybe_cleanup(self) -> None:
        now = self._monotonic()
        if self._cleaning or now < self._next_cleanup:
            return
        self._cleaning = True
        self._next_cleanup = now + self._cleanup_interval
        try:
            await self.cleanup()
        except Exception as exc:  # housekeeping must never fail a recording
            logger.warning("usage_cleanup_failed", error_type=type(exc).__name__)
        finally:
            self._cleaning = False

    async def cleanup(self) -> int:
        """Delete at most cleanup_batch dedupe rows older than the retention."""
        cutoff = self._clock() - self._retention
        async with self._db.transaction() as session:
            old = (
                select(UsageBatch.project_id, UsageBatch.batch_id)
                .where(UsageBatch.recorded_at < cutoff)
                .limit(self._cleanup_batch)
            )
            result = await session.execute(
                delete(UsageBatch).where(
                    tuple_(UsageBatch.project_id, UsageBatch.batch_id).in_(old)
                )
            )
            return result.rowcount or 0
