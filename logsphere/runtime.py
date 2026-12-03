"""Composition root: the only place that wires components together."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import socket
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import structlog
from fastapi import FastAPI

from logsphere.broker import create_broker
from logsphere.common.config import Settings
from logsphere.contracts.ports import Broker, LogStore
from logsphere.control_plane.context import ControlOptions
from logsphere.control_plane.db import Database
from logsphere.control_plane.deletion import DeletionWorker
from logsphere.control_plane.main import create_app as create_control_app
from logsphere.control_plane.providers import (
    SqlKeyVerifier,
    SqlMappingProvider,
    SqlProjectAuthorizer,
    SqlProjectDirectory,
)
from logsphere.alerting.evaluator import run_evaluator
from logsphere.alerting.main import create_app as create_alerting_app
from logsphere.alerting.maintenance import purge_old
from logsphere.common.orm import import_all_tables
from logsphere.ingestion.main import create_app as create_ingestion_app
from logsphere.notifications.worker import run_notification_worker
from logsphere.processing.worker import ProcessingWorker
from logsphere.query.main import create_app as create_query_app
from logsphere.ratelimit import create_rate_limiter
from logsphere.storage import create_log_store
from logsphere.usage.api import create_router as create_usage_router
from logsphere.usage.recorder import SqlUsageRecorder

logger = structlog.get_logger("logsphere.runtime")

API_SERVICES = ("control-plane", "ingestion", "query", "alerting")
_MAINTENANCE_TIMEOUT_SECONDS = 600.0


async def init_database(settings: Settings) -> None:
    import_all_tables()
    db = Database(settings.database_url)
    try:
        await db.create_schema()
    finally:
        await db.close()


def control_options(settings: Settings) -> ControlOptions:
    """One set of options for the control plane and for every authorizer, so a policy
    such as required MFA cannot apply on one API and be skipped on another."""
    return ControlOptions(
        deletion_grace_seconds=settings.deletion_grace_seconds,
        deletion_poll_seconds=settings.deletion_poll_seconds,
        public_base_url=settings.public_base_url,
        require_mfa_for_admins=settings.require_mfa_for_admins,
        require_email_verification=settings.require_email_verification,
    )


@asynccontextmanager
async def api_application(service: str, settings: Settings) -> AsyncIterator[FastAPI]:
    """Build one API with its dependencies and close them afterwards."""
    if service not in API_SERVICES:
        raise ValueError(f"unknown API service: {service}")
    closers: list[Callable[[], Awaitable[None]]] = []
    try:
        db = Database(settings.database_url)
        closers.append(db.close)
        if db.is_sqlite:
            await db.create_schema()  # servers use the init-db command instead
        if service == "control-plane":
            app = create_control_app(settings, database=db, options=control_options(settings))
            # An injected database means the app does not create or close it.
        elif service == "ingestion":
            broker = create_broker(settings)
            closers.append(broker.close)
            limiter = create_rate_limiter(settings)
            closers.append(limiter.close)
            app = create_ingestion_app(
                settings,
                key_verifier=SqlKeyVerifier(db, settings),
                broker=broker,
                rate_limiter=limiter,
            )
        elif service == "query":
            store = create_log_store(settings)
            closers.append(store.close)
            authorizer = SqlProjectAuthorizer(db, settings, options=control_options(settings))
            app = create_query_app(settings, authorizer=authorizer, store=store)
            # Usage is read from the metadata database, next to the log queries.
            app.include_router(create_usage_router(authorizer, db))
        else:
            store = create_log_store(settings)
            closers.append(store.close)
            app = create_alerting_app(
                settings,
                authorizer=SqlProjectAuthorizer(db, settings, options=control_options(settings)),
                store=store,
                directory=SqlProjectDirectory(db),
                database=db,
            )
        # The control plane's lifespan releases its password hashing threads.
        async with app.router.lifespan_context(app):
            yield app
    finally:
        await _close_all(closers)


async def _close_all(closers: list[Callable[[], Awaitable[None]]]) -> None:
    for close in reversed(closers):
        try:
            await close()
        except Exception as exc:
            logger.error("close_failed", error_type=type(exc).__name__)


async def run_maintenance(
    settings: Settings,
    store: LogStore,
    broker: Broker,
    *,
    database: Database | None = None,
    now: Callable[[], datetime] | None = None,
) -> None:
    """One pass of retention cleanup. Each task fails independently."""
    if database is not None:
        try:
            # Bounded batches: repeat until a pass finds nothing, with a cap on passes.
            removed = 0
            for _ in range(20):
                batch = await asyncio.wait_for(purge_old(database), _MAINTENANCE_TIMEOUT_SECONDS)
                removed += batch
                if not batch:
                    break
            logger.info("alert_history_purged", rows=removed)
        except Exception as exc:
            logger.error("alert_purge_failed", error_type=type(exc).__name__)
    current = (now or (lambda: datetime.now(UTC)))()
    try:
        removed = await asyncio.wait_for(store.purge_expired(current), _MAINTENANCE_TIMEOUT_SECONDS)
        logger.info("expired_logs_purged", rows=removed)
    except Exception as exc:
        logger.error("expired_log_purge_failed", error_type=type(exc).__name__)
    purge_dead_letters = getattr(broker, "purge_dead_letters", None)
    if purge_dead_letters is None:
        return  # Kafka expires the dead letter topic through topic retention.
    try:
        cutoff = time.time() - settings.dead_letter_retention_days * 86_400
        removed = await asyncio.wait_for(purge_dead_letters(cutoff), _MAINTENANCE_TIMEOUT_SECONDS)
        logger.info("dead_letters_purged", messages=removed)
    except Exception as exc:
        logger.error("dead_letter_purge_failed", error_type=type(exc).__name__)


def consumer_id() -> str:
    host = "".join(c if c.isalnum() or c in "._-" else "-" for c in socket.gethostname())[:60]
    return f"{host}-{os.getpid()}-{uuid.uuid4().hex[:8]}"


async def run_worker(settings: Settings, stop: asyncio.Event) -> None:
    """Processing, deletion, retention cleanup, alert evaluation and notifications until stop is set."""
    closers: list[Callable[[], Awaitable[None]]] = []
    tasks: list[asyncio.Task] = []
    try:
        db = Database(settings.database_url)
        closers.append(db.close)
        if db.is_sqlite:
            await db.create_schema()
        broker = create_broker(settings)
        closers.append(broker.close)
        store = create_log_store(settings)
        closers.append(store.close)
        # A call must give up well before the partition lease runs out.
        call_timeout = min(30.0, settings.broker_lease_seconds * 0.6)
        processing = ProcessingWorker(
            broker=broker,
            store=store,
            mappings=SqlMappingProvider(db),
            directory=SqlProjectDirectory(db),
            consumer_id=consumer_id(),
            call_timeout_seconds=call_timeout,
            usage=SqlUsageRecorder(db),
        )
        deletion = DeletionWorker(db, store, grace_seconds=settings.deletion_grace_seconds)
        directory = SqlProjectDirectory(db)

        async def maintenance_loop() -> None:
            while not stop.is_set():
                await run_maintenance(settings, store, broker, database=db)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), settings.purge_interval_seconds)

        tasks = [
            asyncio.create_task(processing.run_forever(stop), name="processing"),
            asyncio.create_task(
                deletion.run_forever(stop, settings.deletion_poll_seconds), name="deletion"
            ),
            asyncio.create_task(maintenance_loop(), name="maintenance"),
            asyncio.create_task(
                run_evaluator(settings, stop, database=db, store=store, directory=directory),
                name="alert-evaluator",
            ),
            asyncio.create_task(
                run_notification_worker(settings, stop, database=db), name="notifications"
            ),
        ]
        stopper = asyncio.create_task(stop.wait())
        done, _ = await asyncio.wait({stopper, *tasks}, return_when=asyncio.FIRST_COMPLETED)
        if stopper not in done:
            # A background task ended on its own: stop everything so it is noticed.
            stop.set()
        stopper.cancel()
        _, hung = await asyncio.wait(tasks, timeout=call_timeout + 10)
        for task in hung:
            task.cancel()
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for task, result in zip(tasks, results, strict=True):
            if isinstance(result, Exception):
                logger.error("worker_task_failed", task=task.get_name(), error_type=type(result).__name__)
                raise result
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await _close_all(closers)


def install_stop_signals(stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()

    def handler(_signum: int, _frame: object) -> None:
        loop.call_soon_threadsafe(stop.set)

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), handler)
