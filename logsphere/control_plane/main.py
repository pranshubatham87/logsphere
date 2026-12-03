"""The control plane application."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from logsphere.common.config import Settings
from logsphere.common.http import install_common
from logsphere.contracts.ports import LogStore
from logsphere.control_plane import (
    api_keys,
    audit,
    configuration,
    identity,
    mfa,
    organizations,
    personal_tokens,
    projects,
    saved_queries,
    verification,
)
from logsphere.control_plane.context import Clock, ControlOptions, ControlPlane, utcnow
from logsphere.control_plane.db import Database
from logsphere.control_plane.deletion import DeletionWorker
from logsphere.control_plane.mailer import Mailer, create_mailer
from logsphere.control_plane.security import PasswordService, SecretHasher

_SHUTDOWN_SECONDS = 10.0


def create_app(
    settings: Settings,
    *,
    database: Database | None = None,
    log_store: LogStore | None = None,
    mailer: Mailer | None = None,
    options: ControlOptions | None = None,
    clock: Clock = utcnow,
) -> FastAPI:
    """Build the control plane.

    Without ``mailer`` the app sends through SMTP when it is configured (see
    mailer.create_mailer) and otherwise drops mail. Without ``database`` the app opens settings.database_url, creates missing
    tables at startup and closes it at shutdown. With ``log_store`` the app also
    runs a DeletionWorker while it is up. Passed-in objects are never closed here.
    """
    options = options or ControlOptions()
    owns_database = database is None
    db = database or Database(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if owns_database:
            await db.create_schema()
        stop = asyncio.Event()
        task = None
        if log_store is not None:
            worker = DeletionWorker(
                db, log_store, grace_seconds=options.deletion_grace_seconds, clock=clock
            )
            task = asyncio.create_task(worker.run_forever(stop, options.deletion_poll_seconds))
        try:
            yield
        finally:
            stop.set()
            if task is not None:
                # An interrupted deletion is safe: its claim expires and it is retried.
                _, still_running = await asyncio.wait({task}, timeout=_SHUTDOWN_SECONDS)
                for pending in still_running:
                    pending.cancel()
                await asyncio.gather(task, return_exceptions=True)
            await app.state.control_plane.pat_usage.drain()
            app.state.control_plane.passwords.close()
            if owns_database:
                await db.close()

    app = FastAPI(title="LogSphere Control Plane", lifespan=lifespan)
    install_common(app, service="control-plane", max_body_bytes=settings.max_request_bytes)
    app.state.control_plane = ControlPlane(
        db=db,
        settings=settings,
        options=options,
        secrets=SecretHasher(settings.secret_key.get_secret_value()),
        passwords=PasswordService(
            time_cost=options.argon2_time_cost,
            memory_cost=options.argon2_memory_cost,
            parallelism=options.argon2_parallelism,
            workers=options.argon2_workers,
        ),
        mailer=mailer or create_mailer(settings, options.public_base_url),
        clock=clock,
    )
    app.state.readiness_checks.append(db.ping)
    for module in (
        identity,
        organizations,
        projects,
        api_keys,
        configuration,
        saved_queries,
        audit,
        mfa,
        personal_tokens,
        verification,
    ):
        app.include_router(module.router)
    return app
