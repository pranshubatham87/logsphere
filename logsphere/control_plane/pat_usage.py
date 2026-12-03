"""Last-used tracking of personal access tokens without write contention.

Authenticating a token is a read. Recording that it was used must not turn every
request into a write (SQLite has one writer; PostgreSQL would lock the hot row), so:

* a token is written at most once per ``granularity`` per process, and the UPDATE is
  conditional, so several instances together write about once per period too;
* the write runs in a background task, never on the request path;
* at most ``max_pending`` writes are in flight; further touches are skipped (the value
  is approximate by design);
* a failed write is logged (type only) and forgotten.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime, timedelta
from uuid import UUID

import structlog
from sqlalchemy import or_, update

from logsphere.control_plane.db import Database
from logsphere.control_plane.tables import PersonalAccessToken

logger = structlog.get_logger("logsphere.control_plane.pat")


class LastUsedTracker:
    def __init__(
        self,
        db: Database,
        *,
        granularity: timedelta,
        max_pending: int,
        clock: Callable[[], datetime],
        max_tracked: int = 10_000,
    ) -> None:
        self._db = db
        self._granularity = granularity
        self._max_pending = max_pending
        self._clock = clock
        self._max_tracked = max_tracked
        self._seen: dict[UUID, datetime] = {}
        self._tasks: set[asyncio.Task[None]] = set()

    def touch(self, token_id: UUID) -> None:
        """Note a use. Returns at once; never raises."""
        now = self._clock()
        last = self._seen.get(token_id)
        if last is not None and now - last < self._granularity:
            return
        if len(self._tasks) >= self._max_pending:
            return
        if len(self._seen) >= self._max_tracked:
            # Bounded memory: forgetting only means one extra conditional UPDATE.
            self._seen.clear()
        self._seen[token_id] = now
        try:
            task = asyncio.get_running_loop().create_task(self._write(token_id, now))
        except RuntimeError:
            return
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _write(self, token_id: UUID, now: datetime) -> None:
        try:
            async with self._db.transaction() as session:
                await session.execute(
                    update(PersonalAccessToken)
                    .where(
                        PersonalAccessToken.id == token_id,
                        or_(
                            PersonalAccessToken.last_used_at.is_(None),
                            PersonalAccessToken.last_used_at < now - self._granularity,
                        ),
                    )
                    .values(last_used_at=now)
                )
        except Exception as exc:
            self._seen.pop(token_id, None)
            logger.warning("pat_last_used_failed", error_type=type(exc).__name__)

    async def drain(self) -> None:
        """Wait for pending writes (shutdown and tests)."""
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
