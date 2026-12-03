"""LogStore on one SQLite file: for development and single-node deployments.

Durability: WAL with synchronous=FULL, so a committed batch has been fsynced.
Several processes on one host may share the file; network filesystems are not
supported by SQLite locking. Every operation runs on this store's own threads
with its own connection, never on the event loop.

Sharing: one tenant may occupy only tenant_read_threads read threads and
tenant_max_pending waiting or running reads; its further reads wait their turn
within their own time limit. ping has a thread of its own. Both limits are per
store instance (per process).

Erasure: after delete_project or purge_expired removed rows, their content is
gone from the database files. secure_delete zeroes freed content, VACUUM rewrites
the file (page rebalancing leaves copies that secure_delete does not reach), and
the WAL, which holds older pages, is truncated.
Cost: VACUUM rewrites the whole database, needs about as much free disk again and
holds the write lock, so writes wait or fail as unavailable meanwhile.
vacuum_after_delete=False trades that cost for leftover fragments.
Limits: VACUUM or truncation that is blocked (another writer, a reader older than
busy_timeout_seconds, full disk) is logged, does not fail the deletion, and is
retried by the next delete or purge call of this instance; a pending VACUUM is
forgotten on restart. Between expiry and purge the data is still on disk. Blocks
freed by the filesystem, SSD remapping, snapshots and backups are out of reach.
"""

from __future__ import annotations

import asyncio
import json
import math
import sqlite3
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar
from uuid import UUID

import structlog

from logsphere.contracts.errors import PermanentStorageError, QueryTimeout, StorageUnavailable
from logsphere.contracts.models import ProcessedEvent
from logsphere.contracts.query import (
    ATTRIBUTE_PREFIX,
    TOP_LEVEL_FIELDS,
    AggregateBucket,
    FieldInfo,
    Filter,
    LogQuery,
    Operator,
    SearchPage,
    SortOrder,
)
from logsphere.storage import common

T = TypeVar("T")

logger = structlog.get_logger("logsphere.storage.sqlite")

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS logs (
        tenant_id TEXT NOT NULL,
        project_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        batch_id TEXT NOT NULL,
        environment TEXT NOT NULL,
        timestamp_us INTEGER NOT NULL,
        received_us INTEGER NOT NULL,
        ingested_us INTEGER NOT NULL,
        expires_us INTEGER NOT NULL,
        level TEXT NOT NULL,
        level_original TEXT NOT NULL,
        service TEXT NOT NULL,
        message TEXT NOT NULL,
        trace_id TEXT NOT NULL,
        span_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        raw_event TEXT NOT NULL,
        attributes TEXT NOT NULL,
        attribute_fields TEXT NOT NULL,
        PRIMARY KEY (tenant_id, project_id, event_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS logs_time ON logs (tenant_id, project_id, timestamp_us, event_id)",
    "CREATE INDEX IF NOT EXISTS logs_service ON logs (tenant_id, project_id, service, timestamp_us, event_id)",
    "CREATE INDEX IF NOT EXISTS logs_level ON logs (tenant_id, project_id, level, timestamp_us, event_id)",
    "CREATE INDEX IF NOT EXISTS logs_trace ON logs (tenant_id, project_id, trace_id, timestamp_us, event_id)",
    "CREATE INDEX IF NOT EXISTS logs_expiry ON logs (expires_us)",
)

_COLUMNS = (
    "tenant_id", "project_id", "event_id", "batch_id", "environment", "timestamp_us",
    "received_us", "ingested_us", "expires_us", "level", "level_original", "service", "message",
    "trace_id", "span_id", "request_id", "raw_event", "attributes", "attribute_fields",
)
_SELECT = ", ".join(_COLUMNS[:-1])
_KEY_COLUMNS = {"tenant_id", "project_id", "event_id"}
# A stored row is replaced only when it has already expired (and so is invisible)
# and the new one lives longer. Otherwise the first write wins.
_UPSERT = (
    f"INSERT INTO logs ({', '.join(_COLUMNS)}) VALUES ({', '.join('?' * len(_COLUMNS))}) "
    "ON CONFLICT (tenant_id, project_id, event_id) DO UPDATE SET "
    + ", ".join(f"{c} = excluded.{c}" for c in _COLUMNS if c not in _KEY_COLUMNS)
    + " WHERE logs.expires_us <= ? AND excluded.expires_us > logs.expires_us"
)

_RANGE_SQL = {Operator.GT: ">", Operator.GTE: ">=", Operator.LT: "<", Operator.LTE: "<="}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _contains(haystack: Any, lowered_needle: str) -> bool:
    return isinstance(haystack, str) and lowered_needle in haystack.lower()


def _json_path(field: str) -> str:
    # Segments were restricted to [A-Za-z0-9_-] by the Filter validator.
    segments = field[len(ATTRIBUTE_PREFIX) :].split(".")
    return "$" + "".join(f'."{segment}"' for segment in segments)


def _number(value: int | float) -> int | float:
    # SQLite integers are 64 bit; anything larger can only be compared as a float.
    if isinstance(value, int) and not common.INT64_MIN <= value <= common.INT64_MAX:
        try:
            return float(value)
        except OverflowError:
            return math.inf if value > 0 else -math.inf
    return value


def _placeholders(values: Sequence[Any]) -> str:
    return ", ".join("?" * len(values))


def _attribute_matches(path: str, values: Sequence[Any]) -> tuple[str, list[Any]]:
    """Type strict equality of a present attribute with any of the values."""
    texts = [v for v in values if isinstance(v, str)]
    booleans = sorted({"true" if v else "false" for v in values if isinstance(v, bool)})
    numbers = [
        _number(v)
        for v in values
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v == v  # NaN equals nothing
    ]
    clauses: list[str] = []
    params: list[Any] = []
    if texts:
        clauses.append(
            "(json_type(attributes, ?) = 'text' AND "
            f"json_extract(attributes, ?) IN ({_placeholders(texts)}))"
        )
        params += [path, path, *texts]
    if booleans:
        clauses.append(f"json_type(attributes, ?) IN ({_placeholders(booleans)})")
        params += [path, *booleans]
    if numbers:
        clauses.append(
            "(json_type(attributes, ?) IN ('integer', 'real') AND "
            f"json_extract(attributes, ?) IN ({_placeholders(numbers)}))"
        )
        params += [path, path, *numbers]
    if not clauses:
        return "0", []
    return f"({' OR '.join(clauses)})", params


def _compile_filter(item: Filter) -> tuple[str, list[Any]]:
    op, value = item.operator, item.value
    if item.field in TOP_LEVEL_FIELDS:
        column = item.field  # from a fixed allowlist
        if op is Operator.EXISTS:
            return f"{column} <> ''", []
        if op is Operator.EQ:
            return f"{column} = ?", [value]
        if op is Operator.NE:
            return f"{column} <> ?", [value]
        if op is Operator.IN:
            assert isinstance(value, tuple)
            return f"{column} IN ({_placeholders(value)})", list(value)
        if op is Operator.CONTAINS:
            return f"ls_contains({column}, ?)", [str(value).lower()]
        raise PermanentStorageError("unsupported filter")

    path = _json_path(item.field)
    present = "json_type(attributes, ?) IS NOT NULL"
    if op is Operator.EXISTS:
        return present, [path]
    if op is Operator.EQ:
        return _attribute_matches(path, (value,))
    if op is Operator.IN:
        assert isinstance(value, tuple)
        return _attribute_matches(path, value)
    if op is Operator.NE:
        matches, params = _attribute_matches(path, (value,))
        # CASE keeps a NULL comparison result from hiding a present attribute.
        return f"({present} AND NOT CASE WHEN {matches} THEN 1 ELSE 0 END)", [path, *params]
    if op is Operator.CONTAINS:
        return (
            "(json_type(attributes, ?) = 'text' AND ls_contains(json_extract(attributes, ?), ?))",
            [path, path, str(value).lower()],
        )
    assert isinstance(value, (int, float))
    if value != value:
        return "0", []
    return (
        "(json_type(attributes, ?) IN ('integer', 'real') AND "
        f"json_extract(attributes, ?) {_RANGE_SQL[op]} ?)",
        [path, path, _number(value)],
    )


def _compile_where(query: LogQuery, now_us: int) -> tuple[str, list[Any]]:
    clauses = [
        "tenant_id = ?",
        "project_id = ?",
        "timestamp_us >= ?",
        "timestamp_us < ?",
        # The unary plus stops the planner from preferring the expiry index.
        "+expires_us > ?",
    ]
    params: list[Any] = [
        str(query.tenant_id),
        str(query.project_id),
        common.query_micros(query.start),
        common.query_micros(query.end),
        now_us,
    ]
    for item in query.filters:
        clause, values = _compile_filter(item)
        clauses.append(clause)
        params += values
    if query.search_text:
        clauses.append("ls_contains(message, ?)")
        params.append(query.search_text.lower())
    return " AND ".join(clauses), params


def compile_search(query: LogQuery, now_us: int) -> tuple[str, list[Any]]:
    where, params = _compile_where(query, now_us)
    direction, comparison = ("DESC", "<") if query.sort is SortOrder.DESC else ("ASC", ">")
    if query.cursor is not None:
        where += f" AND (timestamp_us, event_id) {comparison} (?, ?)"
        params += [common.query_micros(query.cursor.timestamp), query.cursor.event_id]
    sql = (
        f"SELECT {_SELECT} FROM logs WHERE {where} "
        f"ORDER BY timestamp_us {direction}, event_id {direction} LIMIT ?"
    )
    return sql, [*params, query.limit + 1]


def _to_row(event: ProcessedEvent) -> tuple[Any, ...]:
    return (
        str(event.tenant_id),
        str(event.project_id),
        event.event_id,
        event.batch_id,
        event.environment,
        common.to_micros(event.timestamp),
        common.to_micros(event.received_at),
        common.to_micros(event.ingested_at),
        common.to_micros(event.expires_at),
        event.level.value,
        event.level_original,
        event.service,
        event.message,
        event.trace_id,
        event.span_id,
        event.request_id,
        event.raw_event,
        common.dump_attributes(event.attributes),
        json.dumps(common.attribute_fields(event.attributes), separators=(",", ":")),
    )


def _event(row: Sequence[Any]) -> ProcessedEvent:
    # _SELECT ends with raw_event, attributes.
    return common.event_from_row(row[:-1], row[-1])


@dataclass
class _TenantSlots:
    running: asyncio.Semaphore
    users: int = 0


class SqliteLogStore:
    def __init__(
        self,
        path: str | Path,
        *,
        clock: Callable[[], datetime] = _utc_now,
        read_threads: int = 8,
        tenant_read_threads: int | None = None,
        max_pending: int = 64,
        tenant_max_pending: int = 32,
        busy_timeout_seconds: float = 5.0,
        default_timeout_seconds: float = 10.0,
        delete_batch_size: int = 1000,
        progress_instructions: int = 1000,
        vacuum_after_delete: bool = True,
    ) -> None:
        if str(path) in ("", ":memory:"):
            raise ValueError("SqliteLogStore needs a file path")
        if tenant_read_threads is None:
            tenant_read_threads = max(1, read_threads // 4)
        limits = (delete_batch_size, read_threads, tenant_read_threads, max_pending)
        if min(*limits, tenant_max_pending) < 1:
            raise ValueError("limits must be positive")
        self._tenant_threads = tenant_read_threads
        self._tenant_max_pending = tenant_max_pending
        # Reads waiting or running, per tenant. Only touched on the event loop.
        self._tenants: dict[UUID, _TenantSlots] = {}
        self._reads = 0
        self.path = Path(path)
        self._clock = clock
        self._max_pending = max_pending
        self._busy_timeout = busy_timeout_seconds
        self._default_timeout = default_timeout_seconds
        self._delete_batch = delete_batch_size
        self._vacuum_enabled = vacuum_after_delete
        self._vacuum_due = False
        self._progress_instructions = progress_instructions
        self._readers = ThreadPoolExecutor(read_threads, thread_name_prefix="ls-sqlite-read")
        # One writer thread: SQLite allows one write transaction at a time anyway.
        self._writer = ThreadPoolExecutor(1, thread_name_prefix="ls-sqlite-write")
        # Readiness must not depend on how busy the readers are.
        self._pinger = ThreadPoolExecutor(1, thread_name_prefix="ls-sqlite-ping")
        self._lock = threading.Lock()
        self._init_lock = threading.Lock()
        self._initialized = False
        self._pending = {id(e): 0 for e in (self._readers, self._writer, self._pinger)}
        self._closed = False
        self._contains = _contains

    # -- connections and execution -------------------------------------------------

    def _open(self, busy_timeout: float) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=busy_timeout, isolation_level=None)
        try:
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA secure_delete = ON")  # a per connection setting
            connection.create_function("ls_contains", 2, self._contains, deterministic=True)
        except BaseException:
            connection.close()
            raise
        return connection

    def _ensure_schema(self) -> None:
        if self._initialized:
            return
        with self._init_lock:
            if self._initialized:
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            deadline = time.monotonic() + max(self._busy_timeout, 1.0)
            while True:
                try:
                    with closing(self._open(self._busy_timeout)) as connection:
                        connection.execute("PRAGMA journal_mode = WAL")
                        connection.execute("BEGIN IMMEDIATE")
                        for statement in _SCHEMA:
                            connection.execute(statement)
                        connection.execute("COMMIT")
                    break
                except sqlite3.OperationalError as exc:
                    # Switching to WAL reports "locked" at once, ignoring the busy
                    # timeout, when another process is doing the same.
                    if "locked" not in str(exc) or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.02)
            self._initialized = True

    async def _submit(
        self,
        executor: ThreadPoolExecutor,
        work: Callable[[threading.Event], T],
        timeout: float | None,
        on_done: Callable[[], None] | None = None,
    ) -> T:
        """on_done is called exactly once, when the work has really ended."""
        key = id(executor)
        loop = asyncio.get_running_loop()
        with self._lock:
            refused = None
            if self._closed:
                refused = "The log store is closed"
            elif self._pending[key] >= self._max_pending:
                refused = "The log store is busy"
            else:
                self._pending[key] += 1
        if refused is not None:
            if on_done is not None:
                on_done()
            raise StorageUnavailable(refused)
        cancelled = threading.Event()

        def run() -> T:
            try:
                return work(cancelled)
            except (sqlite3.IntegrityError, sqlite3.DataError, OverflowError, UnicodeError) as exc:
                raise PermanentStorageError(f"data was rejected ({type(exc).__name__})") from None
            except (sqlite3.Error, OSError) as exc:
                if cancelled.is_set() or getattr(exc, "sqlite_errorname", "") == "SQLITE_INTERRUPT":
                    raise QueryTimeout("The query exceeded its time limit") from None
                if getattr(exc, "sqlite_errorname", "") == "SQLITE_TOOBIG":
                    raise PermanentStorageError("a value is too large to store") from None
                raise StorageUnavailable("Log storage is unavailable") from exc

        def release() -> None:
            with self._lock:
                self._pending[key] -= 1

        def done(_future: Any) -> None:
            release()
            if on_done is not None and not loop.is_closed():
                loop.call_soon_threadsafe(on_done)  # this may run on a worker thread

        try:
            future = executor.submit(run)
        except RuntimeError:
            release()
            if on_done is not None:
                on_done()
            raise StorageUnavailable("The log store is closed") from None
        future.add_done_callback(done)
        try:
            async with asyncio.timeout(None if timeout is None else timeout + 0.5):
                return await asyncio.wrap_future(future)
        except TimeoutError:
            cancelled.set()
            raise QueryTimeout("The query exceeded its time limit") from None
        except asyncio.CancelledError:
            cancelled.set()  # interrupts a running read
            raise

    async def _tenant_slot(self, tenant_id: UUID, deadline: float) -> Callable[[], None]:
        """Wait for one of the tenant's read threads. Returns how to give it back."""
        slots = self._tenants.get(tenant_id)
        users = slots.users if slots else 0
        if users >= self._tenant_max_pending or self._reads >= self._max_pending:
            raise StorageUnavailable("The log store is busy")
        if slots is None:
            slots = _TenantSlots(asyncio.Semaphore(self._tenant_threads))
            self._tenants[tenant_id] = slots
        slots.users += 1
        self._reads += 1

        def leave() -> None:
            slots.users -= 1
            self._reads -= 1
            if not slots.users:
                del self._tenants[tenant_id]

        try:
            async with asyncio.timeout(max(0.0, deadline - time.monotonic())):
                await slots.running.acquire()
        except TimeoutError:
            leave()
            raise QueryTimeout("The query exceeded its time limit") from None
        except BaseException:
            leave()
            raise

        def give_back() -> None:
            slots.running.release()
            leave()

        return give_back

    async def _read(
        self,
        work: Callable[[sqlite3.Connection], T],
        timeout: float,
        tenant_id: UUID | None = None,
    ) -> T:
        """tenant_id None is the readiness check, which has its own thread."""
        deadline = time.monotonic() + timeout

        def run(cancelled: threading.Event) -> T:
            self._ensure_schema()
            remaining = deadline - time.monotonic()
            if remaining <= 0 or cancelled.is_set():
                raise QueryTimeout("The query exceeded its time limit")
            with closing(self._open(min(remaining, self._busy_timeout))) as connection:
                connection.set_progress_handler(
                    lambda: cancelled.is_set() or time.monotonic() > deadline,
                    self._progress_instructions,
                )
                return work(connection)

        if tenant_id is None:
            return await self._submit(self._pinger, run, timeout)
        give_back = await self._tenant_slot(tenant_id, deadline)
        remaining = max(0.0, deadline - time.monotonic())
        return await self._submit(self._readers, run, remaining, give_back)

    async def _write(self, work: Callable[[sqlite3.Connection], T]) -> T:
        def run(_cancelled: threading.Event) -> T:
            self._ensure_schema()
            with closing(self._open(self._busy_timeout)) as connection:
                # Closing a connection with an open transaction rolls it back.
                connection.execute("BEGIN IMMEDIATE")
                result = work(connection)
                connection.execute("COMMIT")
                return result

        return await self._submit(self._writer, run, None)

    def _now_us(self) -> int:
        return common.query_micros(self._clock())

    # -- LogStore ------------------------------------------------------------------

    async def write_batch(self, events: Sequence[ProcessedEvent]) -> int:
        if not events:
            return 0
        batch = common.first_per_identity(events)

        def work(connection: sqlite3.Connection) -> int:
            now_us = self._now_us()
            before = connection.total_changes
            connection.executemany(_UPSERT, ((*_to_row(event), now_us) for event in batch))
            return connection.total_changes - before

        return await self._write(work)

    async def search(self, query: LogQuery) -> SearchPage:
        def work(connection: sqlite3.Connection) -> SearchPage:
            sql, params = compile_search(query, self._now_us())
            rows = connection.execute(sql, params).fetchall()
            return SearchPage(
                events=tuple(_event(row) for row in rows[: query.limit]),
                has_more=len(rows) > query.limit,
            )

        return await self._read(work, query.timeout_seconds, query.tenant_id)

    async def get_event(
        self, tenant_id: UUID, project_id: UUID, event_id: str
    ) -> ProcessedEvent | None:
        def work(connection: sqlite3.Connection) -> ProcessedEvent | None:
            row = connection.execute(
                f"SELECT {_SELECT} FROM logs WHERE tenant_id = ? AND project_id = ? "
                "AND event_id = ? AND +expires_us > ?",
                (str(tenant_id), str(project_id), event_id, self._now_us()),
            ).fetchone()
            return None if row is None else _event(row)

        return await self._read(work, self._default_timeout, tenant_id)

    async def fields(
        self, tenant_id: UUID, project_id: UUID, start: datetime, end: datetime, limit: int
    ) -> list[FieldInfo]:
        limit = max(0, min(limit, common.MAX_FIELDS_LIMIT))

        def work(connection: sqlite3.Connection) -> list[FieldInfo]:
            where = (
                "tenant_id = ? AND project_id = ? AND timestamp_us >= ? AND timestamp_us < ? "
                "AND +expires_us > ?"
            )
            params = (
                str(tenant_id),
                str(project_id),
                common.query_micros(start),
                common.query_micros(end),
                self._now_us(),
            )
            names = common.DISCOVERABLE_TOP_LEVEL
            totals = ", ".join(f"TOTAL({name} <> '')" for name in names)
            counts = connection.execute(f"SELECT {totals} FROM logs WHERE {where}", params).fetchone()
            found = [
                FieldInfo(name=name, types=("string",), count=int(count))
                for name, count in zip(names, counts, strict=True)
                if count
            ]
            rows = connection.execute(
                "SELECT json_extract(f.value, '$[0]') AS name, "
                "group_concat(DISTINCT json_extract(f.value, '$[1]')), COUNT(*) AS n "
                f"FROM logs, json_each(logs.attribute_fields) AS f WHERE {where} "
                "GROUP BY name ORDER BY n DESC, name LIMIT ?",
                (*params, limit),
            ).fetchall()
            found += [
                FieldInfo(name=name, types=tuple(sorted(types.split(","))), count=count)
                for name, types, count in rows
            ]
            return found[:limit]

        return await self._read(work, self._default_timeout, tenant_id)

    async def aggregate(
        self, query: LogQuery, interval_seconds: int, group_by: str | None
    ) -> list[AggregateBucket]:
        common.check_aggregate(query, interval_seconds, group_by)
        interval = interval_seconds * 1_000_000
        group = group_by if group_by is not None else "NULL"  # allowlisted above

        def work(connection: sqlite3.Connection) -> list[AggregateBucket]:
            where, params = _compile_where(query, self._now_us())
            # The double modulo floors correctly for times before 1970 too.
            rows = connection.execute(
                "SELECT timestamp_us - ((timestamp_us % ?) + ?) % ? AS bucket, "
                f"{group} AS grp, COUNT(*) FROM logs WHERE {where} "
                "GROUP BY bucket, grp ORDER BY bucket, grp LIMIT ?",
                (interval, interval, interval, *params, common.MAX_AGGREGATE_BUCKETS + 1),
            ).fetchall()
            if len(rows) > common.MAX_AGGREGATE_BUCKETS:
                raise common.too_many_buckets()
            return [
                AggregateBucket(bucket_start=common.from_micros(bucket), group=grp, count=count)
                for bucket, grp, count in rows
            ]

        return await self._read(work, query.timeout_seconds, query.tenant_id)

    async def _delete_in_batches(self, condition: str, params: tuple[Any, ...]) -> int:
        """Short transactions so that writers in this and other processes get a turn."""
        sql = f"DELETE FROM logs WHERE rowid IN (SELECT rowid FROM logs WHERE {condition} LIMIT ?)"
        total = 0
        while True:
            deleted = await self._write(
                lambda connection: connection.execute(sql, (*params, self._delete_batch)).rowcount
            )
            total += deleted
            if deleted and self._vacuum_enabled:
                self._vacuum_due = True
            if deleted < self._delete_batch:
                break
        # Also after removing nothing: an earlier call may have been blocked.
        await self._erase_remnants()
        return total

    async def _maintain(self, statement: str) -> list[Any]:
        """Run one statement outside a transaction on the writer thread."""

        def run(_cancelled: threading.Event) -> list[Any]:
            self._ensure_schema()
            with closing(self._open(self._busy_timeout)) as connection:
                return connection.execute(statement).fetchall()

        return await self._submit(self._writer, run, None)

    async def _erase_remnants(self) -> None:
        """Best effort, see the module notes on erasure."""
        if self._vacuum_due:
            self._vacuum_due = False
            try:
                await self._maintain("VACUUM")
            except BaseException as exc:
                self._vacuum_due = True
                if not isinstance(exc, StorageUnavailable):
                    raise
                logger.warning("sqlite_vacuum_postponed")
        try:
            truncated = (await self._maintain("PRAGMA wal_checkpoint(TRUNCATE)"))[0][0] == 0
        except StorageUnavailable:
            truncated = False
        if not truncated:
            logger.warning("sqlite_wal_not_truncated")

    async def delete_project(self, tenant_id: UUID, project_id: UUID) -> int:
        return await self._delete_in_batches(
            "tenant_id = ? AND project_id = ?", (str(tenant_id), str(project_id))
        )

    async def purge_expired(self, now: datetime) -> int:
        return await self._delete_in_batches("expires_us <= ?", (common.query_micros(now),))

    async def ping(self) -> None:
        await self._read(
            lambda connection: connection.execute("SELECT 1 FROM logs LIMIT 1").fetchone(),
            self._default_timeout,
        )

    async def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        for executor in (self._readers, self._writer, self._pinger):
            await asyncio.to_thread(executor.shutdown, True, cancel_futures=False)
