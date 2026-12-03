"""The outbox delivery worker.

Guarantees
----------
* At-least-once. A row is marked delivered only after the sender returned. A crash (or a lost
  lease) between sending and marking leads to a second delivery after the lease expires; the
  receiver deduplicates with the Idempotency-Key (= notification_outbox.idempotency_key).
* Race free across instances: a row is claimed with a conditional UPDATE (status pending, due,
  lease free); exactly one instance gets rowcount 1. The result is written only by the holder of
  the current lease token. The lease must outlive one send() (sized from the sender).
* Time bound: a row is retried until it is max_age_seconds old (default 24 h, backoff capped at
  10 minutes), so a receiver outage of hours loses nothing. Rows that did die of a transient cause
  (attempts_exhausted, age_exceeded) can be put back with redrive_dead() after recovery.
* Rows of projects that are not active any more are dead-lettered as project_inactive.
* Retry classification: Unavailable (and a send that exceeds its deadline) is retried with
  exponential backoff and full jitter; every other exception is permanent and dead-letters the row
  at once. After max_attempts claims the row is dead-lettered with "attempts_exhausted". The
  attempt counter is incremented when the row is claimed, so a crash loop on one row is bounded too.
* No duplicate storm: one row is one delivery; retries are spaced by backoff, never immediate;
  a cycle claims at most batch_size rows and sends with bounded concurrency.
* Dead rows are kept (status "dead", last_error is a fixed category, never a response body or
  URL) and the outcome is written to alert_history for audits. Firing does not prove delivery:
  the history shows whether the notification arrived.
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import or_, select, update

from logsphere.alerting import metrics
from logsphere.alerting.secrets import SecretBox, SecretUnreadable
from logsphere.alerting.tables import (
    AlertDestination,
    AlertHistory,
    AlertRule,
    NotificationOutbox,
)
from logsphere.common.config import Settings
from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import Notification, NotificationSender
from logsphere.control_plane.db import Database
from logsphere.control_plane.tables import Project
from logsphere.notifications.errors import PermanentDeliveryError

logger = structlog.get_logger("logsphere.notifications.worker")


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class WorkerStats:
    claimed: int = 0
    delivered: int = 0
    retried: int = 0
    dead: int = 0
    lost_leases: int = 0


@dataclass(frozen=True)
class _Claimed:
    id: uuid.UUID
    token: str
    attempts: int
    notification: Notification
    tenant_id: uuid.UUID
    project_id: uuid.UUID
    transition: str
    origin: datetime


class NotificationWorker:
    def __init__(
        self,
        database: Database,
        sender: NotificationSender,
        secrets: SecretBox,
        *,
        worker_id: str | None = None,
        clock: Callable[[], datetime] = _utcnow,
        lease_seconds: float | None = None,
        max_attempts: int = 200,
        batch_size: int = 20,
        concurrency: int = 4,
        backoff_base_seconds: float = 5.0,
        backoff_cap_seconds: float = 600.0,
        max_age_seconds: float = 86_400.0,
        random_fraction: Callable[[], float] = random.random,
        poll_seconds: float = 2.0,
    ) -> None:
        if max_attempts < 1 or batch_size < 1 or concurrency < 1:
            raise ValueError("limits must be positive")
        self._db = database
        self._sender = sender
        self._secrets = secrets
        self._id = (worker_id or uuid.uuid4().hex)[:64]
        self._clock = clock
        needed = float(getattr(sender, "max_total_seconds", 30.0)) * 1.5 + 10.0
        self._lease_seconds = needed if lease_seconds is None else lease_seconds
        self._send_timeout = self._lease_seconds * 0.8
        self._max_attempts = max_attempts
        self._batch = batch_size
        self._concurrency = concurrency
        self._base = backoff_base_seconds
        self._cap = backoff_cap_seconds
        self._max_age = timedelta(seconds=max_age_seconds)
        self._fraction = random_fraction
        self._poll = poll_seconds

    async def run_once(self) -> WorkerStats:
        stats = WorkerStats()
        claimed = await self._claim(stats)
        gate = asyncio.Semaphore(self._concurrency)

        async def deliver(item: _Claimed) -> None:
            async with gate:
                await self._deliver(item, stats)

        await asyncio.gather(*(deliver(item) for item in claimed))
        return stats

    # ------------------------------------------------------------------ claim

    async def _claim(self, stats: WorkerStats) -> list[_Claimed]:
        now = self._clock()
        items: list[_Claimed] = []
        async with self._db.transaction() as session:
            rows = (
                await session.execute(
                    select(NotificationOutbox.id)
                    .where(
                        NotificationOutbox.status == "pending",
                        NotificationOutbox.next_attempt_at <= now,
                        or_(
                            NotificationOutbox.lease_expires_at.is_(None),
                            NotificationOutbox.lease_expires_at <= now,
                        ),
                    )
                    .order_by(NotificationOutbox.next_attempt_at, NotificationOutbox.id)
                    .limit(self._batch)
                )
            ).scalars().all()
            for row_id in rows:
                token = str(uuid.uuid4())
                result = await session.execute(
                    update(NotificationOutbox)
                    .where(
                        NotificationOutbox.id == row_id,
                        NotificationOutbox.status == "pending",
                        NotificationOutbox.next_attempt_at <= now,
                        or_(
                            NotificationOutbox.lease_expires_at.is_(None),
                            NotificationOutbox.lease_expires_at <= now,
                        ),
                    )
                    .values(
                        lease_token=token,
                        lease_expires_at=now + timedelta(seconds=self._lease_seconds),
                        attempts=NotificationOutbox.attempts + 1,
                    )
                )
                if result.rowcount != 1:
                    continue
                row = await session.get(NotificationOutbox, row_id, populate_existing=True)
                if row is None:
                    continue
                if row.attempts > self._max_attempts:
                    # Claimed max_attempts times without a recorded outcome: a crash loop.
                    await self._finish_in(session, row, token, "dead", "attempts_exhausted", now)
                    stats.dead += 1
                    metrics.NOTIFICATIONS.labels(row.destination_type, "dead").inc()
                    continue
                items.append(
                    _Claimed(
                        id=row.id,
                        token=token,
                        attempts=row.attempts,
                        tenant_id=row.tenant_id,
                        project_id=row.project_id,
                        transition=row.transition,
                        origin=row.redriven_at or row.created_at,
                        notification=Notification(
                            destination_type=row.destination_type,
                            destination_id=row.destination_id,
                            alert_id=row.alert_id,
                            idempotency_key=row.idempotency_key,
                            subject=row.subject,
                            body=row.body,
                            payload=dict(row.payload_json),
                        ),
                    )
                )
        stats.claimed += len(items)
        return items

    # ---------------------------------------------------------------- deliver

    async def _deliver(self, item: _Claimed, stats: WorkerStats) -> None:
        notification = item.notification
        outcome: str
        category: str | None = None
        try:
            config = await self._load_config(item)
            await asyncio.wait_for(self._sender.send(notification, config), self._send_timeout)
            outcome = "delivered"
        except PermanentDeliveryError as exc:
            outcome, category = "dead", exc.category[:64]
        except SecretUnreadable:
            outcome, category = "dead", "secret_unreadable"
        except (Unavailable, TimeoutError) as exc:
            category = "timeout" if isinstance(exc, TimeoutError) else "unavailable"
            outcome = "retry"
            if item.attempts >= self._max_attempts:
                outcome, category = "dead", "attempts_exhausted"
            elif self._clock() - item.origin >= self._max_age:
                outcome, category = "dead", "age_exceeded"
        except asyncio.CancelledError:
            raise  # the lease expires and another worker retries
        except Exception as exc:
            logger.error("notification_sender_crashed", error_type=type(exc).__name__)
            outcome, category = "dead", "sender_error"
        try:
            await self._finish(item, outcome, category, stats)
        except Unavailable:
            # Outcome not saved. The lease expires and the row is delivered again (at-least-once).
            logger.warning("notification_outcome_not_saved", outbox_id=str(item.id))

    async def _load_config(self, item: _Claimed) -> dict[str, Any]:
        async with self._db.read() as session:
            project = await session.get(Project, item.project_id)
            if project is None or project.status != "active":
                raise PermanentDeliveryError("project_inactive")
            destination = await session.get(AlertDestination, item.notification.destination_id)
        if destination is None or destination.project_id != item.project_id:
            raise PermanentDeliveryError("destination_deleted")
        config: dict[str, Any] = dict(destination.config_json)
        if destination.secret_enc:
            config["secret"] = self._secrets.decrypt(destination.id, destination.secret_enc)
        return config

    async def _finish(
        self, item: _Claimed, outcome: str, category: str | None, stats: WorkerStats
    ) -> None:
        now = self._clock()
        async with self._db.transaction() as session:
            row = (
                await session.execute(
                    select(NotificationOutbox)
                    .where(
                        NotificationOutbox.id == item.id,
                        NotificationOutbox.lease_token == item.token,
                        NotificationOutbox.status == "pending",
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if row is None:
                stats.lost_leases += 1
                return
            if outcome == "retry":
                delay = min(self._cap, self._base * (2 ** (item.attempts - 1)))
                row.next_attempt_at = now + timedelta(seconds=delay * (0.5 + 0.5 * self._fraction()))
                row.last_error = category
                row.lease_token = None
                row.lease_expires_at = None
                stats.retried += 1
            else:
                await self._finish_in(session, row, item.token, outcome, category, now)
                if outcome == "delivered":
                    stats.delivered += 1
                else:
                    stats.dead += 1
        metrics.NOTIFICATIONS.labels(item.notification.destination_type, outcome).inc()

    async def _finish_in(
        self, session: Any, row: NotificationOutbox, token: str, status: str, category: str | None,
        now: datetime,
    ) -> None:
        row.status = status
        row.last_error = category
        row.finished_at = now
        row.lease_token = None
        row.lease_expires_at = None
        rule = await session.get(AlertRule, row.alert_id)
        if rule is not None:
            session.add(
                AlertHistory(
                    rule_id=rule.id,
                    tenant_id=rule.tenant_id,
                    project_id=rule.project_id,
                    at=now,
                    kind="notification",
                    value=None,
                    incident_id=row.payload_json.get("incident_id"),
                    detail={
                        "destination_id": str(row.destination_id),
                        "destination_type": row.destination_type,
                        "transition": row.transition,
                        "status": status,
                        "attempts": row.attempts,
                        "error": category,
                    },
                )
            )

    # ------------------------------------------------------------------- loop

    async def run_forever(self, stop: asyncio.Event) -> None:
        failures = 0
        while not stop.is_set():
            busy = False
            try:
                stats = await self.run_once()
                busy = stats.claimed >= self._batch
                failures = 0
            except asyncio.CancelledError:
                raise
            except Unavailable:
                failures += 1
                logger.warning("notification_cycle_unavailable", failures=failures)
            except Exception as exc:
                failures += 1
                logger.error("notification_cycle_failed", error_type=type(exc).__name__)
            if busy:
                continue
            pause = self._poll if failures == 0 else min(30.0, self._poll * (2 ** min(failures, 5)))
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), pause)


REDRIVABLE = ("attempts_exhausted", "age_exceeded", "timeout", "unavailable")


async def redrive_dead(
    database: Database,
    *,
    project_id: uuid.UUID | None = None,
    limit: int = 500,
    now: datetime | None = None,
) -> int:
    """Put dead rows whose failure was transient back into the queue (after a receiver outage).

    Permanent failures (rejected_by_receiver, destination_deleted, project_inactive, ...) are
    never redriven. The idempotency key is unchanged, so receivers deduplicate a delivery that
    did arrive. Bounded by limit; call again for more. Returns the number of rows requeued.
    """
    at = now or _utcnow()
    async with database.transaction() as session:
        statement = select(NotificationOutbox.id).where(
            NotificationOutbox.status == "dead", NotificationOutbox.last_error.in_(REDRIVABLE)
        )
        if project_id is not None:
            statement = statement.where(NotificationOutbox.project_id == project_id)
        ids = (await session.scalars(statement.order_by(NotificationOutbox.created_at).limit(limit))).all()
        if not ids:
            return 0
        result = await session.execute(
            update(NotificationOutbox)
            .where(NotificationOutbox.id.in_(list(ids)), NotificationOutbox.status == "dead")
            .values(
                status="pending", attempts=0, next_attempt_at=at, last_error=None,
                finished_at=None, redriven_at=at, lease_token=None, lease_expires_at=None,
            )
        )
        return result.rowcount


async def run_notification_worker(
    settings: Settings,
    stop: asyncio.Event,
    *,
    database: Database | None = None,
    sender: NotificationSender | None = None,
    worker_id: str | None = None,
) -> None:
    """Run until stop is set. Anything not passed in is created from settings and closed here."""
    from logsphere.notifications.senders import create_sender

    owned_database = database is None
    if database is None:
        database = Database(settings.database_url)
    try:
        worker = NotificationWorker(
            database,
            sender or create_sender(settings),
            SecretBox.from_settings(settings),
            worker_id=worker_id,
        )
        await worker.run_forever(stop)
    finally:
        if owned_database:
            with contextlib.suppress(Exception):
                await database.close()
