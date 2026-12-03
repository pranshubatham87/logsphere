"""Retention and deletion helpers for the alerting tables.

The Lead calls these from the worker maintenance loop:

* ``purge_old(database, ...)``: bounded batches; deletes alert_history older than history_days
  and finished (delivered or dead) outbox rows older than outbox_days. Returns rows deleted;
  call it repeatedly until it returns 0 or once per maintenance tick.
* ``delete_project_alerting(session, project_id)``: removes every alerting row of a project
  (destinations with their sealed secrets, rules, state, history, outbox). Call it inside the
  transaction that finally deletes the project, because outbox rows have no foreign key.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.alerting.tables import (
    AlertDestination,
    AlertHistory,
    AlertRule,
    AlertState,
    NotificationOutbox,
)
from logsphere.control_plane.db import Database


async def purge_old(
    database: Database,
    *,
    history_days: int = 90,
    outbox_days: int = 14,
    batch_size: int = 500,
    now: datetime | None = None,
) -> int:
    at = now or datetime.now(UTC)
    total = 0
    async with database.transaction() as session:
        seqs = (
            await session.scalars(
                select(AlertHistory.seq)
                .where(AlertHistory.at < at - timedelta(days=history_days))
                .order_by(AlertHistory.seq)
                .limit(batch_size)
            )
        ).all()
        if seqs:
            total += (
                await session.execute(delete(AlertHistory).where(AlertHistory.seq.in_(list(seqs))))
            ).rowcount
        ids = (
            await session.scalars(
                select(NotificationOutbox.id)
                .where(
                    NotificationOutbox.status.in_(("delivered", "dead")),
                    NotificationOutbox.finished_at < at - timedelta(days=outbox_days),
                )
                .order_by(NotificationOutbox.finished_at)
                .limit(batch_size)
            )
        ).all()
        if ids:
            total += (
                await session.execute(delete(NotificationOutbox).where(NotificationOutbox.id.in_(list(ids))))
            ).rowcount
    return total


async def delete_project_alerting(session: AsyncSession, project_id: UUID) -> None:
    rule_ids = select(AlertRule.id).where(AlertRule.project_id == project_id)
    await session.execute(delete(AlertHistory).where(AlertHistory.rule_id.in_(rule_ids)))
    await session.execute(delete(AlertState).where(AlertState.rule_id.in_(rule_ids)))
    await session.execute(delete(NotificationOutbox).where(NotificationOutbox.project_id == project_id))
    await session.execute(delete(AlertRule).where(AlertRule.project_id == project_id))
    await session.execute(delete(AlertDestination).where(AlertDestination.project_id == project_id))
