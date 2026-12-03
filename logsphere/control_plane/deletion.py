"""Asynchronous project deletion (blueprint section 13).

State: active -> pending_deletion (API, blocks ingestion at once) -> deleted.

* A project is touched only ``grace_seconds`` after the request. The grace period
  must exceed the longest time a processing worker may take between checking the
  project state and finishing its write.
* It is marked deleted only after a purge followed by a second purge that finds
  nothing. A final sweep, another grace period later, removes late writes.
* A claim with an expiry keeps two workers apart. If a claim expires while a purge
  is still running, a second worker may purge too (delete_project is idempotent),
  but only the claim holder records the result.
* Failures are retried forever with capped exponential backoff: abandoning a
  deletion is not an acceptable outcome.

Only log data in the LogStore is removed here. Broker backlog expires or is
dropped by processing; archives and backups are outside this worker.
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID

import structlog
from prometheus_client import Counter
from sqlalchemy import delete, func, or_, select, tuple_, update

from logsphere.contracts.models import ProjectStatus
from logsphere.contracts.ports import LogStore
from logsphere.control_plane import audit
from logsphere.control_plane.context import Clock, utcnow
from logsphere.control_plane.db import Database
from logsphere.alerting.tables import (
    AlertDestination,
    AlertHistory,
    AlertRule,
    AlertState,
    NotificationOutbox,
)
from logsphere.control_plane.tables import Project, SavedQuery
from logsphere.usage.tables import UsageBatch, UsageHourly

logger = structlog.get_logger("logsphere.control_plane.deletion")

DELETIONS = Counter(
    "logsphere_control_project_deletions_total", "Project deletion attempts", ["outcome"]
)


# Rows removed per statement and statements per transaction: bounds lock time and memory.
_CHUNK = 1000
_MAX_PASSES = 50


async def delete_project_rows(session, project_id: UUID, chunk: int = _CHUNK) -> int:
    """Delete one bounded chunk per table of everything that belongs to the project.

    Saved queries, alert rules (with state and history), destinations (sealed secrets,
    recipient addresses), the notification outbox and usage counters. Children first.
    Idempotent: a second call finds nothing. Returns the rows removed.
    """
    rule_ids = select(AlertRule.id).where(AlertRule.project_id == project_id)
    steps = [
        (AlertHistory, (AlertHistory.seq,), AlertHistory.project_id == project_id),
        (AlertState, (AlertState.rule_id,), AlertState.rule_id.in_(rule_ids)),
        (AlertRule, (AlertRule.id,), AlertRule.project_id == project_id),
        (AlertDestination, (AlertDestination.id,), AlertDestination.project_id == project_id),
        (NotificationOutbox, (NotificationOutbox.id,), NotificationOutbox.project_id == project_id),
        (UsageHourly, (UsageHourly.project_id, UsageHourly.hour_start),
         UsageHourly.project_id == project_id),
        (UsageBatch, (UsageBatch.project_id, UsageBatch.batch_id),
         UsageBatch.project_id == project_id),
        (SavedQuery, (SavedQuery.id,), SavedQuery.project_id == project_id),
    ]
    removed = 0
    for table, key, condition in steps:
        keys = select(*key).where(condition).limit(chunk)
        statement = delete(table).where(
            (key[0].in_(keys)) if len(key) == 1 else tuple_(*key).in_(keys)
        )
        result = await session.execute(statement.execution_options(synchronize_session=False))
        removed += result.rowcount or 0
    return removed


@dataclass(frozen=True)
class _Claim:
    project_id: UUID
    tenant_id: UUID
    token: str
    attempts: int


class DeletionWorker:
    def __init__(
        self,
        db: Database,
        log_store: LogStore,
        *,
        grace_seconds: float,
        clock: Clock = utcnow,
        delete_timeout_seconds: float = 300.0,
        retry_base_seconds: float = 5.0,
        retry_max_seconds: float = 3600.0,
        batch_size: int = 20,
    ) -> None:
        if grace_seconds < 0 or delete_timeout_seconds <= 0 or batch_size < 1:
            raise ValueError("invalid deletion worker settings")
        self._db = db
        self._store = log_store
        self._grace = timedelta(seconds=grace_seconds)
        self._clock = clock
        self._timeout = delete_timeout_seconds
        # Covers the two purge calls of one attempt.
        self._lease = timedelta(seconds=2 * delete_timeout_seconds + 60)
        self._retry_base = retry_base_seconds
        self._retry_max = retry_max_seconds
        self._batch = batch_size

    def _due(self, status: ProjectStatus):
        now = self._clock()
        conditions = [
            Project.status == status.value,
            or_(Project.next_attempt_at.is_(None), Project.next_attempt_at <= now),
            or_(Project.claim_expires_at.is_(None), Project.claim_expires_at <= now),
        ]
        if status is ProjectStatus.PENDING_DELETION:
            conditions.append(Project.deletion_requested_at <= now - self._grace)
        else:
            conditions += [Project.swept_at.is_(None), Project.deleted_at <= now - self._grace]
        return conditions

    async def _candidates(self, status: ProjectStatus) -> list[UUID]:
        async with self._db.read() as session:
            return list(
                await session.scalars(
                    select(Project.id)
                    .where(*self._due(status))
                    # Least recently tried first, so failing projects cannot starve others.
                    .order_by(
                        func.coalesce(Project.next_attempt_at, Project.deletion_requested_at),
                        Project.id,
                    )
                    .limit(self._batch)
                )
            )

    async def _claim(self, project_id: UUID, status: ProjectStatus) -> _Claim | None:
        token = secrets.token_hex(16)
        async with self._db.transaction() as session:
            result = await session.execute(
                update(Project)
                .where(Project.id == project_id, *self._due(status))
                .values(
                    claim_token=token,
                    claim_expires_at=self._clock() + self._lease,
                    attempts=Project.attempts + 1,
                )
                .execution_options(synchronize_session=False)
            )
            if result.rowcount != 1:
                return None
            row = (
                await session.execute(
                    select(Project.organization_id, Project.attempts).where(
                        Project.id == project_id
                    )
                )
            ).one()
        return _Claim(project_id, row.organization_id, token, row.attempts)

    async def _finish(self, claim: _Claim, **values) -> bool:
        """Update only if this worker still holds the claim."""
        async with self._db.transaction() as session:
            result = await session.execute(
                update(Project)
                .where(Project.id == claim.project_id, Project.claim_token == claim.token)
                .values(claim_token=None, claim_expires_at=None, **values)
            )
            return result.rowcount == 1

    async def _purge_once(self, claim: _Claim) -> int:
        return await asyncio.wait_for(
            self._store.delete_project(claim.tenant_id, claim.project_id), self._timeout
        )

    async def _purge(self, claim: _Claim) -> tuple[int, bool] | None:
        """Return (rows removed, verified empty), or None after recording a failure."""
        try:
            removed = await self._purge_once(claim)
            late = await self._purge_once(claim)
        except Exception as exc:
            delay = min(self._retry_max, self._retry_base * 2 ** min(claim.attempts - 1, 30))
            DELETIONS.labels("failed").inc()
            # Store errors may quote data, so only the type is logged.
            logger.error(
                "project_deletion_failed",
                project_id=str(claim.project_id),
                attempt=claim.attempts,
                retry_in_seconds=delay,
                error_type=type(exc).__name__,
            )
            await self._finish(claim, next_attempt_at=self._clock() + timedelta(seconds=delay))
            return None
        return removed + late, late == 0

    async def _delete(self, claim: _Claim) -> bool:
        purged = await self._purge(claim)
        if purged is None:
            return False
        removed, empty = purged
        if not empty:
            DELETIONS.labels("still_writing").inc()
            logger.warning("project_deletion_still_receiving_data", project_id=str(claim.project_id))
            delay = max(self._grace, timedelta(seconds=self._retry_base))
            await self._finish(claim, next_attempt_at=self._clock() + delay)
            return False
        async with self._db.transaction() as session:
            now = self._clock()
            result = await session.execute(
                update(Project)
                .where(
                    Project.id == claim.project_id,
                    Project.claim_token == claim.token,
                    Project.status == ProjectStatus.PENDING_DELETION.value,
                )
                .values(
                    status=ProjectStatus.DELETED.value,
                    deleted_at=now,
                    claim_token=None,
                    claim_expires_at=None,
                    next_attempt_at=None,
                    attempts=0,
                )
            )
            if result.rowcount != 1:
                return False  # another worker took over and records the outcome
            # Saved filters, alert rules, destination secrets and usage rows can hold customer
            # data. Bounded passes; whatever is left is removed by the sweep.
            for _ in range(_MAX_PASSES):
                if not await delete_project_rows(session, claim.project_id):
                    break
            audit.record(
                session,
                now=now,
                action="project.deleted",
                target_type="project",
                target_id=claim.project_id,
                organization_id=claim.tenant_id,
                project_id=claim.project_id,
                request_id="",
                details={"rows_removed": removed},
            )
        DELETIONS.labels("deleted").inc()
        logger.info("project_deleted", project_id=str(claim.project_id), rows_removed=removed)
        return True

    async def _sweep(self, claim: _Claim) -> None:
        purged = await self._purge(claim)
        if purged is None:
            return
        removed, empty = purged
        for _ in range(_MAX_PASSES):
            async with self._db.transaction() as session:
                chunk = await delete_project_rows(session, claim.project_id)
            removed += chunk
            if not chunk:
                break
        now = self._clock()
        if removed or not empty:
            logger.warning(
                "project_deletion_removed_late_data",
                project_id=str(claim.project_id),
                rows_removed=removed,
            )
            # Sweep again until a pass finds nothing.
            delay = max(self._grace, timedelta(seconds=self._retry_base))
            await self._finish(claim, next_attempt_at=now + delay)
        else:
            await self._finish(claim, swept_at=now, next_attempt_at=None)

    async def run_once(self) -> int:
        """Process due work once. Return how many projects became deleted."""
        pending = await self._candidates(ProjectStatus.PENDING_DELETION)
        # Listed first, so a project deleted in this run is swept only in a later one.
        to_sweep = await self._candidates(ProjectStatus.DELETED)
        deleted = 0
        for project_id in pending:
            claim = await self._claim(project_id, ProjectStatus.PENDING_DELETION)
            if claim is not None and await self._delete(claim):
                deleted += 1
        for project_id in to_sweep:
            claim = await self._claim(project_id, ProjectStatus.DELETED)
            if claim is not None:
                await self._sweep(claim)
        return deleted

    async def run_forever(self, stop: asyncio.Event, poll_seconds: float = 60.0) -> None:
        while not stop.is_set():
            try:
                await self.run_once()
            except Exception as exc:
                logger.error("deletion_cycle_failed", error_type=type(exc).__name__)
            try:
                await asyncio.wait_for(stop.wait(), poll_seconds)
            except TimeoutError:
                pass
