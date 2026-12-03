"""Alembic environment: async SQLAlchemy engine, SQLite and PostgreSQL.

The URL is, in order: ``alembic -x url=...``, the ``sqlalchemy.url`` option set by
``logsphere.migrations.runner``, then the Database settings (LOGSPHERE_DATABASE_URL or
.env, same default as Settings.database_url). The full application Settings are not
needed, so no secret key is required to migrate.

Concurrency: the whole run is one transaction. SQLite starts it with BEGIN IMMEDIATE
(the second process waits for the first, then finds the database at head); PostgreSQL
takes the same advisory lock as Database.create_schema first.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from alembic import context
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import event, text
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from logsphere.common.config import Settings
from logsphere.common.orm import import_all_tables
from logsphere.control_plane.db import _SCHEMA_LOCK_ID
from logsphere.control_plane.tables import Base

import_all_tables()  # other components' tables join the metadata once they exist
target_metadata = Base.metadata
config = context.config

_SQLITE_BUSY_SECONDS = 60.0


class _DatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="LOGSPHERE_", env_file=".env", extra="ignore")

    database_url: str = Settings.model_fields["database_url"].default


def database_url() -> str:
    given = context.get_x_argument(as_dictionary=True).get("url")
    return given or config.get_main_option("sqlalchemy.url") or _DatabaseSettings().database_url


def _options(url: Any) -> dict[str, Any]:
    options: dict[str, Any] = {"poolclass": NullPool, "hide_parameters": True}
    if url.get_backend_name() == "sqlite":
        options["connect_args"] = {"timeout": _SQLITE_BUSY_SECONDS}
    return options


def run_migrations_offline() -> None:
    context.configure(
        url=database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def _do_run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        transactional_ddl=True,
    )
    with context.begin_transaction():
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": _SCHEMA_LOCK_ID})
        context.run_migrations()


async def run_migrations_online() -> None:
    url = make_url(database_url())
    engine = create_async_engine(url, **_options(url))
    if url.get_backend_name() == "sqlite":

        @event.listens_for(engine.sync_engine, "connect")
        def _on_connect(dbapi_connection: Any, _record: Any) -> None:
            # Explicit transactions: DDL inside BEGIN IMMEDIATE, rolled back on failure.
            dbapi_connection.isolation_level = None

        @event.listens_for(engine.sync_engine, "begin")
        def _on_begin(connection: Any) -> None:
            connection.exec_driver_sql("BEGIN IMMEDIATE")

    try:
        async with engine.connect() as connection:
            await connection.run_sync(_do_run)
            await connection.commit()
    finally:
        await engine.dispose()


def _run_online() -> None:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(run_migrations_online())
        return
    # Called from inside a running loop (an async caller): use a private loop in a thread.
    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(asyncio.run, run_migrations_online()).result()


if context.is_offline_mode():
    run_migrations_offline()
else:
    _run_online()
