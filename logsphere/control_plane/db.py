"""Metadata database access (PostgreSQL in production, SQLite in tests and development).

Concurrency model
-----------------
Every change goes through ``Database.transaction()``.

* SQLite: the transaction starts with ``BEGIN IMMEDIATE``, so writers are
  serialized across processes before they read anything.
* PostgreSQL (READ COMMITTED): callers lock the row that guards an invariant with
  ``SELECT ... FOR UPDATE`` (normally the organization) before reading, or use a
  single conditional ``UPDATE`` and check the row count.

Database failures surface as ``Unavailable``; constraint violations as ``Conflict``.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import structlog
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from logsphere.common.redaction import redact_text
from logsphere.contracts.errors import Conflict, Unavailable
from logsphere.control_plane.tables import Base

logger = structlog.get_logger("logsphere.control_plane.db")

_BEGIN_OPTION = "logsphere_sqlite_begin"
_SCHEMA_LOCK_ID = 0x4C6F6753  # arbitrary, only has to be stable


class Database:
    def __init__(
        self,
        url: str,
        *,
        busy_timeout_seconds: float = 5.0,
        lock_timeout_seconds: float = 10.0,
    ) -> None:
        parsed = make_url(url)
        self.is_sqlite = parsed.get_backend_name() == "sqlite"
        self._lock_timeout = lock_timeout_seconds
        options: dict[str, Any] = {"hide_parameters": True}
        if self.is_sqlite:
            path = parsed.database
            if not path or path == ":memory:":
                raise ValueError("the metadata database needs a file; :memory: is not supported")
            if not path.startswith("file:"):
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            options["connect_args"] = {"timeout": busy_timeout_seconds}
        else:
            options.update(pool_pre_ping=True, pool_size=10, max_overflow=10, pool_timeout=10)
            if parsed.get_driver_name() == "asyncpg":
                options["connect_args"] = {
                    "timeout": 10,
                    "command_timeout": 20,
                    "server_settings": {"statement_timeout": "15000", "lock_timeout": "10000"},
                }
        self.engine = create_async_engine(parsed, **options)
        write_engine = self.engine
        # Serializes writers inside this process so they do not spin on SQLite's busy handler.
        self._write_lock: asyncio.Lock | None = None
        if self.is_sqlite:
            self._install_sqlite_hooks()
            write_engine = self.engine.execution_options(**{_BEGIN_OPTION: "BEGIN IMMEDIATE"})
            self._write_lock = asyncio.Lock()
        self._write_engine = write_engine
        self._read_sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self._write_sessions = async_sessionmaker(write_engine, expire_on_commit=False)

    def _install_sqlite_hooks(self) -> None:
        sync_engine = self.engine.sync_engine

        @event.listens_for(sync_engine, "connect")
        def _on_connect(dbapi_connection: Any, _record: Any) -> None:
            # Take transaction control away from the driver so BEGIN is explicit.
            dbapi_connection.isolation_level = None
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.execute("PRAGMA synchronous=FULL")
            finally:
                cursor.close()

        @event.listens_for(sync_engine, "begin")
        def _on_begin(connection: Any) -> None:
            statement = connection.get_execution_options().get(_BEGIN_OPTION, "BEGIN")
            if statement:
                connection.exec_driver_sql(statement)

    @asynccontextmanager
    async def _translate_errors(self) -> AsyncIterator[None]:
        try:
            yield
        except IntegrityError as exc:
            logger.info("metadata_constraint_violation", error_type=type(exc.orig).__name__)
            raise Conflict("The resource already exists or was changed concurrently") from None
        except (SQLAlchemyError, OSError) as exc:
            # Messages can carry row values, so only the type is logged.
            original = getattr(exc, "orig", None)
            logger.error(
                "metadata_database_error",
                error_type=type(exc).__name__,
                driver_error=type(original).__name__ if original is not None else None,
                reason=redact_text(str(original))[:120] if self.is_sqlite and original else None,
            )
            raise Unavailable("The metadata database is unavailable", retry_after=1) from None

    @asynccontextmanager
    async def read(self) -> AsyncIterator[AsyncSession]:
        """A read-only session. Nothing done here is committed."""
        async with self._translate_errors():
            async with self._read_sessions() as session:
                yield session

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncSession]:
        """Commit on success, roll back on any exception. Do not nest."""
        lock = self._write_lock
        if lock is not None:
            try:
                await asyncio.wait_for(lock.acquire(), self._lock_timeout)
            except TimeoutError:
                raise Unavailable("The metadata database is busy", retry_after=1) from None
        try:
            async with self._translate_errors():
                async with self._write_sessions() as session:
                    async with session.begin():
                        yield session
        finally:
            if lock is not None:
                lock.release()

    async def create_schema(self) -> None:
        """Create missing tables. Safe to run from several instances. Not a migration tool."""
        async with self._translate_errors():
            if self.is_sqlite:
                await self._enable_wal()
            async with self._write_engine.begin() as connection:
                if self.engine.dialect.name == "postgresql":
                    await connection.execute(
                        text("SELECT pg_advisory_xact_lock(:id)"), {"id": _SCHEMA_LOCK_ID}
                    )
                await connection.run_sync(Base.metadata.create_all)

    async def _enable_wal(self) -> None:
        # The journal mode cannot change inside a transaction.
        raw = self.engine.execution_options(**{_BEGIN_OPTION: None})
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._lock_timeout
        delay = 0.01
        while True:
            try:
                async with raw.connect() as connection:
                    await connection.exec_driver_sql("PRAGMA journal_mode=WAL")
                return
            except OperationalError as exc:
                # SQLite reports "locked" here without calling the busy handler.
                if "locked" not in str(exc.orig).lower() or loop.time() >= deadline:
                    raise
            await asyncio.sleep(delay)
            delay = min(delay * 2, 0.2)

    async def ping(self) -> None:
        async with self.read() as session:
            await session.execute(text("SELECT 1 FROM users LIMIT 1"))

    async def close(self) -> None:
        await self.engine.dispose()
