"""A durable single-host broker stored in one SQLite file.

Guarantees
    Durability   publish returns after a WAL commit with synchronous=FULL, so an
                 acknowledged message survives a process crash. Surviving power loss
                 depends on the disk honouring flushes and has not been tested.
    Ordering     per partition; one key always maps to one partition.
    Delivery     at least once. A message comes back until its group commits it.
    Ownership    a partition has at most one owner per group. Each change of owner
                 increments a generation, and commits with an old one are rejected.
    Backlog      at most max_backlog messages not yet committed by every group, and
                 at most max_tenant_share of that for one tenant (the part of the key
                 before ':'). Both are checked inside the publish transaction. With a
                 share of s, about 1/s busy tenants can still fill the backlog.
    Deletion     secure_delete overwrites deleted rows and freed pages with zeros in
                 the database file. Earlier copies remain in the WAL until it is
                 truncated: by purge_dead_letters or delete_group when no reader or
                 writer is in the way, or when the last connection closes. Nothing is
                 promised about filesystem or SSD remnants, snapshots or backups.

Limits
    One file on one host: no replication. Losing the disk loses the data. All
    processes must share a local filesystem (SQLite WAL does not work over network
    filesystems). Every write is serialized by SQLite's single writer lock.
    Leases use the host's wall clock. A clock jump can move a partition early or
    late, but never lets an outdated generation commit.
    A group that stops consuming pins data until the backlog is full and publishing
    is refused (see delete_group). A group that first appears later starts at the oldest retained
    message; data already committed by every earlier group is gone.
    Consumer ids must be unique among live consumers of a group.
    Processing one message must take less than lease_seconds, or another consumer
    may take the partition and the commit is rejected. Commits renew the lease.
    delivery_count counts hand-outs, including ones the consumer never reached.
    Dead letters hold customer data and stay until purge_dead_letters is called.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import sqlite3
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypeVar

import structlog

from logsphere.broker.limits import TenantBacklogFull, tenant_backlog_limit, tenant_of
from logsphere.contracts.errors import BrokerUnavailable, StaleOwner
from logsphere.contracts.models import Frozen
from logsphere.contracts.ports import BrokerMessage, PublishAck

logger = structlog.get_logger("logsphere.broker.sqlite")

SCHEMA_VERSION = 1
DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_CONSUME_MESSAGES = 10_000
MAX_NAME_LENGTH = 256
MAX_REASON_LENGTH = 500

T = TypeVar("T")

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value INTEGER NOT NULL)",
    # next_offset only grows, so offsets are never reused after cleanup.
    """CREATE TABLE IF NOT EXISTS partitions (
        partition INTEGER PRIMARY KEY,
        next_offset INTEGER NOT NULL,
        first_offset INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS messages (
        partition INTEGER NOT NULL,
        msg_offset INTEGER NOT NULL,
        msg_key TEXT NOT NULL,
        value BLOB NOT NULL,
        PRIMARY KEY (partition, msg_offset))""",
    # committed is the offset of the next message the group has not finished.
    """CREATE TABLE IF NOT EXISTS group_partitions (
        group_name TEXT NOT NULL,
        partition INTEGER NOT NULL,
        committed INTEGER NOT NULL,
        owner TEXT,
        generation INTEGER NOT NULL,
        lease_expires REAL NOT NULL,
        PRIMARY KEY (group_name, partition))""",
    """CREATE TABLE IF NOT EXISTS members (
        group_name TEXT NOT NULL,
        consumer_id TEXT NOT NULL,
        expires_at REAL NOT NULL,
        PRIMARY KEY (group_name, consumer_id))""",
    """CREATE TABLE IF NOT EXISTS deliveries (
        group_name TEXT NOT NULL,
        partition INTEGER NOT NULL,
        msg_offset INTEGER NOT NULL,
        attempts INTEGER NOT NULL,
        PRIMARY KEY (group_name, partition, msg_offset))""",
    """CREATE TABLE IF NOT EXISTS dead_letters (
        group_name TEXT NOT NULL,
        partition INTEGER NOT NULL,
        msg_offset INTEGER NOT NULL,
        msg_key TEXT NOT NULL,
        value BLOB NOT NULL,
        reason TEXT NOT NULL,
        consumer_id TEXT NOT NULL,
        delivery_count INTEGER NOT NULL,
        dead_at REAL NOT NULL,
        PRIMARY KEY (group_name, partition, msg_offset))""",
    # Stored messages per tenant, kept exact by the triggers below.
    """CREATE TABLE IF NOT EXISTS tenant_backlog (
        tenant TEXT PRIMARY KEY,
        messages INTEGER NOT NULL)""",
)

# The same rule as limits.tenant_of, applied to a key column.
_TENANT_SQL = "substr({0}, 1, instr({0} || ':', ':') - 1)"

_TRIGGERS = (
    f"""CREATE TRIGGER tenant_backlog_add AFTER INSERT ON messages BEGIN
        INSERT INTO tenant_backlog VALUES ({_TENANT_SQL.format("NEW.msg_key")}, 1)
        ON CONFLICT (tenant) DO UPDATE SET messages = messages + 1;
    END""",
    f"""CREATE TRIGGER tenant_backlog_remove AFTER DELETE ON messages BEGIN
        UPDATE tenant_backlog SET messages = messages - 1
        WHERE tenant = {_TENANT_SQL.format("OLD.msg_key")};
        DELETE FROM tenant_backlog
        WHERE tenant = {_TENANT_SQL.format("OLD.msg_key")} AND messages <= 0;
    END""",
)


class BrokerConfigError(BrokerUnavailable):
    """The broker file does not match this configuration."""


class DeadLetter(Frozen):
    group: str
    partition: int
    offset: int
    key: str
    value: bytes
    reason: str
    consumer_id: str
    delivery_count: int
    dead_at: float


def partition_for(key: str, partitions: int) -> int:
    """Stable across processes and releases, unlike the built-in hash()."""
    digest = hashlib.blake2b(key.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big") % partitions


def _check_name(label: str, value: str) -> None:
    if not isinstance(value, str) or not 0 < len(value) <= MAX_NAME_LENGTH:
        raise ValueError(f"{label} must be a string of 1 to {MAX_NAME_LENGTH} characters")


class SqliteBroker:
    def __init__(
        self,
        path: str | Path,
        *,
        partitions: int,
        max_backlog: int,
        lease_seconds: float,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        max_dead_letters: int | None = None,
        max_tenant_share: float = 1.0,
        busy_timeout_seconds: float = 5.0,
        max_pending_operations: int = 1_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if str(path) in ("", ":memory:"):
            raise ValueError("SqliteBroker needs a file path; an in-memory database is not durable")
        if partitions < 1 or max_backlog < 1 or lease_seconds <= 0:
            raise ValueError("partitions, max_backlog and lease_seconds must be positive")
        self.path = Path(path)
        self.partitions = partitions
        self.max_backlog = max_backlog
        self.lease_seconds = lease_seconds
        self.max_message_bytes = max_message_bytes
        self.max_tenant_backlog = tenant_backlog_limit(max_backlog, max_tenant_share)
        self.max_dead_letters = max_backlog if max_dead_letters is None else max_dead_letters
        self._busy_timeout = busy_timeout_seconds
        self._max_pending = max_pending_operations
        self._clock = clock
        # One thread owns the connection, so SQLite never runs on the event loop.
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sqlite-broker")
        self._conn: sqlite3.Connection | None = None
        self._lock = threading.Lock()
        self._pending = 0
        self._closed = False
        self._cursors: dict[tuple[str, str], int] = {}
        self._release_epochs: dict[tuple[str, str], int] = {}

    # ---- Broker port -------------------------------------------------------

    async def publish(self, key: str, value: bytes) -> PublishAck:
        if not isinstance(key, str) or not isinstance(value, bytes):
            raise TypeError("key must be str and value must be bytes")
        if len(value) > self.max_message_bytes:
            raise BrokerUnavailable("Message is larger than the broker limit")
        partition = partition_for(key, self.partitions)

        tenant = tenant_of(key)

        def operation(conn: sqlite3.Connection) -> PublishAck:
            # The write lock is held, so concurrent publishers cannot pass these too.
            if self.max_tenant_backlog < self.max_backlog:
                row = conn.execute(
                    "SELECT messages FROM tenant_backlog WHERE tenant = ?", (tenant,)
                ).fetchone()
                if row and row[0] >= self.max_tenant_backlog:
                    raise TenantBacklogFull()
            backlog = conn.execute(
                "SELECT COALESCE(SUM(next_offset - first_offset), 0) FROM partitions"
            ).fetchone()[0]
            if backlog >= self.max_backlog:
                raise BrokerUnavailable("Broker backlog is full", retry_after=5)
            offset = conn.execute(
                "UPDATE partitions SET next_offset = next_offset + 1 "
                "WHERE partition = ? RETURNING next_offset - 1",
                (partition,),
            ).fetchall()[0][0]
            conn.execute(
                "INSERT INTO messages (partition, msg_offset, msg_key, value) VALUES (?, ?, ?, ?)",
                (partition, offset, key, value),
            )
            return PublishAck(partition=partition, offset=offset)

        # If the caller is cancelled while the write runs, the outcome is unknown to
        # it; success is only ever reported after COMMIT returned.
        return await self._write(operation)

    async def consume(
        self, group: str, consumer_id: str, *, max_messages: int, wait_seconds: float
    ) -> list[BrokerMessage]:
        _check_name("group", group)
        _check_name("consumer_id", consumer_id)
        if not 1 <= max_messages <= MAX_CONSUME_MESSAGES:
            raise ValueError(f"max_messages must be between 1 and {MAX_CONSUME_MESSAGES}")
        member = (group, consumer_id)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, wait_seconds)
        epoch = self._release_epochs.get(member, 0)
        delay = 0.01
        while True:
            messages = await self._write(
                lambda conn: self._consume_once(conn, group, consumer_id, max_messages)
            )
            remaining = deadline - loop.time()
            if messages or remaining <= 0:
                return messages
            # Polling faster than the lease keeps a waiting member alive.
            await asyncio.sleep(min(delay, remaining, self.lease_seconds / 4))
            delay = min(delay * 2, 0.1)
            if self._release_epochs.get(member, 0) != epoch:
                return []

    async def commit(self, group: str, consumer_id: str, message: BrokerMessage) -> None:
        def operation(conn: sqlite3.Connection) -> None:
            committed = self._check_owner(conn, group, consumer_id, message)
            self._advance(conn, group, message, committed)
            self._renew(conn, group, consumer_id, self._clock())

        await self._write(operation)

    async def dead_letter(
        self, group: str, consumer_id: str, message: BrokerMessage, reason: str
    ) -> None:
        def operation(conn: sqlite3.Connection) -> None:
            committed = self._check_owner(conn, group, consumer_id, message)
            identity = (group, message.partition, message.offset)
            exists = conn.execute(
                "SELECT 1 FROM dead_letters "
                "WHERE group_name = ? AND partition = ? AND msg_offset = ?",
                identity,
            ).fetchone()
            if not exists:
                count = conn.execute("SELECT COUNT(*) FROM dead_letters").fetchone()[0]
                if count >= self.max_dead_letters:
                    # Refusing keeps the message uncommitted, so nothing is lost.
                    raise BrokerUnavailable("Dead letter storage is full")
                stored = None
                if message.offset >= committed:
                    stored = conn.execute(
                        "SELECT msg_key, value FROM messages "
                        "WHERE partition = ? AND msg_offset = ?",
                        (message.partition, message.offset),
                    ).fetchone()
                    if stored is None:
                        raise BrokerUnavailable("Broker data is inconsistent")
                key, value = stored or (message.key, message.value)
                conn.execute(
                    "INSERT INTO dead_letters VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        *identity,
                        key,
                        value,
                        reason[:MAX_REASON_LENGTH],
                        consumer_id,
                        message.delivery_count,
                        self._clock(),
                    ),
                )
            self._advance(conn, group, message, committed)
            self._renew(conn, group, consumer_id, self._clock())

        await self._write(operation)

    async def release(self, group: str, consumer_id: str) -> None:
        member = (group, consumer_id)
        # Stops a consume that is still waiting from joining the group again.
        self._release_epochs[member] = self._release_epochs.get(member, 0) + 1
        self._cursors.pop(member, None)

        def operation(conn: sqlite3.Connection) -> None:
            conn.execute(
                "UPDATE group_partitions SET owner = NULL, lease_expires = 0 "
                "WHERE group_name = ? AND owner = ?",
                member,
            )
            conn.execute("DELETE FROM members WHERE group_name = ? AND consumer_id = ?", member)

        await self._write(operation)

    async def lag(self, group: str) -> int:
        def operation(conn: sqlite3.Connection) -> int:
            # One statement, so it reads a single consistent snapshot.
            return conn.execute(
                "SELECT COALESCE(SUM(p.next_offset - COALESCE(g.committed, p.first_offset)), 0) "
                "FROM partitions p LEFT JOIN group_partitions g "
                "ON g.partition = p.partition AND g.group_name = ?",
                (group,),
            ).fetchone()[0]

        return await self._run(operation)

    async def ping(self) -> None:
        await self._run(
            lambda conn: conn.execute("SELECT value FROM meta WHERE name = 'partitions'").fetchall()
        )

    async def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True

        def shutdown() -> None:
            # Queued behind any running operation on the owning thread.
            self._executor.submit(self._disconnect).result()
            self._executor.shutdown(wait=True)

        await asyncio.to_thread(shutdown)

    # ---- Operations ----------------------------------------------------------

    async def dead_letters(self, group: str, *, limit: int = 100) -> list[DeadLetter]:
        def operation(conn: sqlite3.Connection) -> list[DeadLetter]:
            rows = conn.execute(
                "SELECT group_name, partition, msg_offset, msg_key, value, reason, consumer_id, "
                "delivery_count, dead_at FROM dead_letters WHERE group_name = ? "
                "ORDER BY dead_at, partition, msg_offset LIMIT ?",
                (group, max(0, min(limit, 1_000))),
            ).fetchall()
            fields = list(DeadLetter.model_fields)
            return [DeadLetter(**dict(zip(fields, row, strict=True))) for row in rows]

        return await self._run(operation)

    async def delete_group(self, group: str) -> None:
        """Forget a retired group so that it stops holding data back.

        Its unfinished messages are removed once every remaining group finished them.
        Stop the group's consumers first: a later consume creates the group again.
        """

        def operation(conn: sqlite3.Connection) -> None:
            for table in ("group_partitions", "members", "deliveries"):
                conn.execute(f"DELETE FROM {table} WHERE group_name = ?", (group,))
            for partition in range(self.partitions):
                self._clean_up(conn, partition)

        await self._write(operation)
        await self.truncate_wal()

    async def purge_dead_letters(self, older_than: float) -> int:
        """Delete dead letters quarantined before the given Unix time."""
        removed = await self._write(
            lambda conn: conn.execute(
                "DELETE FROM dead_letters WHERE dead_at < ?", (older_than,)
            ).rowcount
        )
        await self.truncate_wal()
        return removed

    async def truncate_wal(self) -> bool:
        """Empty the WAL, which can still hold deleted data. False if it was busy."""

        def operation(conn: sqlite3.Connection) -> bool:
            return conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()[0][0] == 0

        return await self._run(operation)

    # ---- Transaction bodies (run on the broker thread) -------------------

    def _consume_once(
        self, conn: sqlite3.Connection, group: str, consumer_id: str, max_messages: int
    ) -> list[BrokerMessage]:
        # Read the clock after the write lock is held: waiting for it takes time.
        now = self._clock()
        if not conn.execute(
            "SELECT 1 FROM group_partitions WHERE group_name = ? LIMIT 1", (group,)
        ).fetchone():
            conn.execute(
                "INSERT INTO group_partitions "
                "SELECT ?, partition, first_offset, NULL, 0, 0 FROM partitions",
                (group,),
            )
        conn.execute(
            "DELETE FROM members WHERE group_name = ? AND expires_at <= ? AND consumer_id != ?",
            (group, now, consumer_id),
        )
        row = conn.execute(
            "SELECT expires_at FROM members WHERE group_name = ? AND consumer_id = ?",
            (group, consumer_id),
        ).fetchone()
        # Idle polls only write when the lease is getting old.
        if row is None or row[0] - now < self.lease_seconds * 2 / 3:
            self._renew(conn, group, consumer_id, now)

        members = [
            r[0]
            for r in conn.execute(
                "SELECT consumer_id FROM members WHERE group_name = ? ORDER BY consumer_id",
                (group,),
            )
        ]
        rank = members.index(consumer_id)
        share, extra = divmod(self.partitions, len(members))
        target = share + (1 if rank < extra else 0)

        rows = conn.execute(
            "SELECT partition, owner, lease_expires, generation, committed "
            "FROM group_partitions WHERE group_name = ? ORDER BY partition",
            (group,),
        ).fetchall()
        # partition -> (generation, committed)
        owned = {r[0]: (r[3], r[4]) for r in rows if r[1] == consumer_id}
        if len(owned) > target:
            for partition in sorted(owned)[target:]:
                conn.execute(
                    "UPDATE group_partitions SET owner = NULL, lease_expires = 0 "
                    "WHERE group_name = ? AND partition = ?",
                    (group, partition),
                )
                del owned[partition]
        else:
            for partition, owner, expires, generation, committed in rows:
                if len(owned) >= target:
                    break
                if owner == consumer_id or (owner is not None and expires > now):
                    continue
                conn.execute(
                    "UPDATE group_partitions SET owner = ?, generation = ?, lease_expires = ? "
                    "WHERE group_name = ? AND partition = ?",
                    (consumer_id, generation + 1, now + self.lease_seconds, group, partition),
                )
                owned[partition] = (generation + 1, committed)

        messages = self._fetch(conn, group, consumer_id, owned, max_messages)
        if messages:
            # The consumer gets a full lease to process what it was just handed.
            self._renew(conn, group, consumer_id, now)
        return messages

    def _fetch(
        self,
        conn: sqlite3.Connection,
        group: str,
        consumer_id: str,
        owned: dict[int, tuple[int, int]],
        max_messages: int,
    ) -> list[BrokerMessage]:
        if not owned:
            return []
        member = (group, consumer_id)
        cursor = self._cursors.get(member, 0)
        start = cursor % len(owned)
        ordered = sorted(owned)
        ordered = ordered[start:] + ordered[:start]
        fair_share = -(-max_messages // len(ordered))
        position = {p: owned[p][1] for p in ordered}
        picked: dict[int, list[tuple[int, str, bytes]]] = {p: [] for p in ordered}
        remaining = max_messages
        # First an equal share each, then hand out whatever is left.
        for quota in (fair_share, max_messages):
            for partition in ordered:
                if remaining <= 0:
                    break
                found = conn.execute(
                    "SELECT msg_offset, msg_key, value FROM messages "
                    "WHERE partition = ? AND msg_offset >= ? ORDER BY msg_offset LIMIT ?",
                    (partition, position[partition], min(quota, remaining)),
                ).fetchall()
                if found:
                    picked[partition].extend(found)
                    position[partition] = found[-1][0] + 1
                    remaining -= len(found)

        messages: list[BrokerMessage] = []
        for partition in ordered:
            for offset, key, value in picked[partition]:
                attempts = conn.execute(
                    "INSERT INTO deliveries VALUES (?, ?, ?, 1) "
                    "ON CONFLICT (group_name, partition, msg_offset) "
                    "DO UPDATE SET attempts = attempts + 1 RETURNING attempts",
                    (group, partition, offset),
                ).fetchall()[0][0]
                messages.append(
                    BrokerMessage(
                        partition=partition,
                        offset=offset,
                        key=key,
                        value=bytes(value),
                        delivery_count=attempts,
                        generation=owned[partition][0],
                    )
                )
        if messages:
            self._cursors[member] = cursor + 1
        return messages

    def _check_owner(
        self, conn: sqlite3.Connection, group: str, consumer_id: str, message: BrokerMessage
    ) -> int:
        """Return the committed position, or raise StaleOwner.

        A lease that expired but was not taken over still counts: nobody else has
        been given the data, and refusing would stop a slow consumer forever.
        """
        row = conn.execute(
            "SELECT owner, generation, committed FROM group_partitions "
            "WHERE group_name = ? AND partition = ?",
            (group, message.partition),
        ).fetchone()
        if row is None or row[0] != consumer_id or row[1] != message.generation:
            raise StaleOwner("The consumer no longer owns this partition")
        next_offset = conn.execute(
            "SELECT next_offset FROM partitions WHERE partition = ?", (message.partition,)
        ).fetchone()[0]
        if not 0 <= message.offset < next_offset:
            raise ValueError("message offset was never published")
        return row[2]

    def _advance(
        self, conn: sqlite3.Connection, group: str, message: BrokerMessage, committed: int
    ) -> None:
        position = message.offset + 1
        if position <= committed:
            return
        partition = message.partition
        conn.execute(
            "UPDATE group_partitions SET committed = ? WHERE group_name = ? AND partition = ?",
            (position, group, partition),
        )
        conn.execute(
            "DELETE FROM deliveries WHERE group_name = ? AND partition = ? AND msg_offset < ?",
            (group, partition, position),
        )
        self._clean_up(conn, partition)

    def _clean_up(self, conn: sqlite3.Connection, partition: int) -> None:
        """Delete what every group has finished. With no groups, keep everything."""
        lowest = conn.execute(
            "SELECT MIN(committed) FROM group_partitions WHERE partition = ?", (partition,)
        ).fetchone()[0]
        if lowest is None:
            return
        conn.execute(
            "DELETE FROM messages WHERE partition = ? AND msg_offset < ?", (partition, lowest)
        )
        conn.execute(
            "UPDATE partitions SET first_offset = MAX(first_offset, ?) WHERE partition = ?",
            (lowest, partition),
        )

    def _renew(
        self, conn: sqlite3.Connection, group: str, consumer_id: str, now: float
    ) -> None:
        expires = now + self.lease_seconds
        conn.execute(
            "INSERT INTO members VALUES (?, ?, ?) ON CONFLICT (group_name, consumer_id) "
            "DO UPDATE SET expires_at = excluded.expires_at",
            (group, consumer_id, expires),
        )
        conn.execute(
            "UPDATE group_partitions SET lease_expires = ? WHERE group_name = ? AND owner = ?",
            (expires, group, consumer_id),
        )

    # ---- Connection and threading --------------------------------------------

    async def _write(self, operation: Callable[[sqlite3.Connection], T]) -> T:
        def transaction(conn: sqlite3.Connection) -> T:
            # IMMEDIATE takes the writer lock first, so reads inside the transaction
            # cannot be invalidated by another writer.
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = operation(conn)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        self._disconnect()
                raise
            return result

        return await self._run(transaction)

    async def _run(self, operation: Callable[[sqlite3.Connection], T]) -> T:
        def call() -> T:
            try:
                return operation(self._connection())
            except sqlite3.Error as exc:
                # The error name only: messages could include paths or data.
                logger.warning(
                    "broker_operation_failed",
                    error=getattr(exc, "sqlite_errorname", type(exc).__name__),
                )
                raise BrokerUnavailable("The broker is unavailable", retry_after=1) from exc
            except OSError as exc:
                logger.warning("broker_operation_failed", error=type(exc).__name__)
                raise BrokerUnavailable("The broker is unavailable", retry_after=1) from exc

        with self._lock:
            if self._closed:
                raise BrokerUnavailable("The broker is closed")
            if self._pending >= self._max_pending:
                raise BrokerUnavailable("The broker is overloaded", retry_after=1)
            self._pending += 1
            future: Future[T] = self._executor.submit(call)
        # Counted until the thread is done with it, even if the caller gives up.
        future.add_done_callback(self._operation_done)
        return await asyncio.wrap_future(future)

    def _operation_done(self, _future: Future[Any]) -> None:
        # May run on the submitting thread if the future already finished, so this
        # callback is registered outside the lock.
        with self._lock:
            self._pending -= 1

    def _connection(self) -> sqlite3.Connection:
        if self._conn is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.path, timeout=self._busy_timeout, isolation_level=None)
            try:
                self._initialize(conn)
            except BaseException:
                conn.close()
                raise
            self._conn = conn
        return self._conn

    def _initialize(self, conn: sqlite3.Connection) -> None:
        # Switching a new file to WAL does not wait on the busy handler, so processes
        # that open it at the same moment must retry.
        deadline = time.monotonic() + self._busy_timeout
        while True:
            try:
                mode = conn.execute("PRAGMA journal_mode=WAL").fetchall()[0][0]
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)
        if mode.lower() != "wal":
            raise BrokerConfigError("The broker database cannot use WAL mode")
        conn.execute("PRAGMA synchronous=FULL")
        # Deleted customer data is overwritten, not merely marked free.
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA journal_size_limit=67108864")
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in _SCHEMA:
                conn.execute(statement)
            if not conn.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'tenant_backlog_add'"
            ).fetchone():
                # Count messages stored before the triggers existed.
                conn.execute("DELETE FROM tenant_backlog")
                conn.execute(
                    f"INSERT INTO tenant_backlog SELECT {_TENANT_SQL.format('msg_key')}, "
                    "COUNT(*) FROM messages GROUP BY 1"
                )
                for statement in _TRIGGERS:
                    conn.execute(statement)
            wanted = {"schema_version": SCHEMA_VERSION, "partitions": self.partitions}
            for name, value in wanted.items():
                conn.execute("INSERT OR IGNORE INTO meta VALUES (?, ?)", (name, value))
                stored = conn.execute("SELECT value FROM meta WHERE name = ?", (name,)).fetchone()
                if stored[0] != value:
                    logger.error(
                        "broker_config_mismatch", setting=name, stored=stored[0], configured=value
                    )
                    raise BrokerConfigError(f"The broker file was created with another {name}")
            conn.executemany(
                "INSERT OR IGNORE INTO partitions VALUES (?, 0, 0)",
                [(p,) for p in range(self.partitions)],
            )
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            raise

    def _disconnect(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            with contextlib.suppress(sqlite3.Error):
                conn.close()
