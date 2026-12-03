"""SQLite specific guarantees: persistence, processes, timeouts, failures, indexes."""

import asyncio
import random
import sqlite3
import subprocess
import sys
import textwrap
import time
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from logsphere.common.config import Settings
from logsphere.contracts.errors import PermanentStorageError, QueryTimeout, StorageUnavailable
from logsphere.contracts.query import Cursor
from logsphere.storage import create_log_store
from logsphere.storage.sqlite import SqliteLogStore, compile_search
from tests.storage.factories import NOW, make_event, make_query

ROOT = Path(__file__).resolve().parents[2]


def open_store(path, **options) -> SqliteLogStore:
    options.setdefault("clock", lambda: NOW)
    return SqliteLogStore(path, **options)


@pytest.fixture
def ids():
    return uuid4(), uuid4()


async def test_data_survives_restart_and_two_instances_share_the_file(tmp_path, ids):
    path = tmp_path / "nested" / "dir" / "logs.db"
    first = open_store(path)
    await first.write_batch([make_event(*ids, "kept")])
    await first.close()

    a, b = open_store(path), open_store(path)
    batches = [[make_event(*ids, f"e{n}") for n in range(i, i + 20)] for i in range(0, 100, 10)]
    counts = await asyncio.gather(
        *(store.write_batch(batch) for batch in batches for store in (a, b))
    )
    assert sum(counts) == 110  # e0..e109, each counted new exactly once
    assert len((await b.search(make_query(*ids))).events) == 111
    await a.close()
    await b.close()


WRITER = """
import asyncio, sys
from uuid import UUID
from logsphere.storage.sqlite import SqliteLogStore
from tests.storage.factories import NOW, make_event

async def main():
    path, tenant, project, mode = sys.argv[1], UUID(sys.argv[2]), UUID(sys.argv[3]), sys.argv[4]
    store = SqliteLogStore(path, busy_timeout_seconds=30)
    sys.stdin.readline()
    total = 0
    for start in range(0, 200 if mode == "shared" else 10**9, 10):
        events = [make_event(tenant, project, f"e{n}") for n in range(start, start + 10)]
        total += await store.write_batch(events)
        if mode == "until-killed":
            print(start + 10, flush=True)
    print(total, flush=True)
    await store.close()

asyncio.run(main())
"""


def spawn(path, ids, mode) -> subprocess.Popen:
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r})\n" + textwrap.dedent(WRITER)
    return subprocess.Popen(
        [sys.executable, "-c", code, str(path), str(ids[0]), str(ids[1]), mode],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def test_two_processes_initialise_and_write_the_same_events(tmp_path, ids):
    path = tmp_path / "logs.db"
    processes = [spawn(path, ids, "shared") for _ in range(2)]
    try:
        for process in processes:
            process.stdin.write("go\n")
            process.stdin.flush()
        results = [process.communicate(timeout=50) for process in processes]
    finally:
        for process in processes:
            process.kill()
    assert [p.returncode for p in processes] == [0, 0], [err for _, err in results]
    assert sum(int(out.strip()) for out, _ in results) == 200
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM logs").fetchone()[0] == 200


async def test_acknowledged_batches_survive_a_killed_writer(tmp_path, ids):
    path = tmp_path / "logs.db"
    process = spawn(path, ids, "until-killed")
    try:
        process.stdin.write("go\n")
        process.stdin.flush()
        acknowledged = 0
        while acknowledged < 100:
            line = process.stdout.readline()
            assert line, process.stderr.read()
            acknowledged = int(line)
    finally:
        process.kill()
        process.communicate(timeout=20)
    store = open_store(path)
    events = (await store.search(make_query(*ids))).events
    stored = {event.event_id for event in events}
    assert {f"e{n}" for n in range(acknowledged)} <= stored
    # Batches are atomic: nothing partial is visible.
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM logs").fetchone()[0] % 10 == 0
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    await store.close()


def slow_contains(haystack, needle) -> bool:
    time.sleep(0.005)
    return False


async def slow_store(path, ids) -> SqliteLogStore:
    store = open_store(path, read_threads=1, progress_instructions=50)
    await store.write_batch([make_event(*ids, f"e{i}") for i in range(2000)])
    store._contains = slow_contains  # 2000 rows * 5 ms = at least 10 s per scan
    return store


async def test_timeout_interrupts_execution_and_frees_the_thread(tmp_path, ids):
    store = await slow_store(tmp_path / "logs.db", ids)
    ticks = 0

    async def heartbeat():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    beat = asyncio.create_task(heartbeat())
    started = time.monotonic()
    with pytest.raises(QueryTimeout):
        await store.search(make_query(*ids, search_text="x", timeout_seconds=0.3))
    with pytest.raises(QueryTimeout):
        await store.aggregate(make_query(*ids, search_text="x", timeout_seconds=0.3), 86_400, None)
    # The only read thread is free again, so the query really stopped.
    assert len((await store.search(make_query(*ids, limit=5, timeout_seconds=2))).events) == 5
    assert time.monotonic() - started < 4
    assert ticks >= 20  # the event loop kept running
    beat.cancel()
    await store.close()


async def test_cancelling_the_caller_interrupts_the_query(tmp_path, ids):
    store = await slow_store(tmp_path / "logs.db", ids)
    task = asyncio.create_task(
        store.search(make_query(*ids, search_text="x", timeout_seconds=30))
    )
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    started = time.monotonic()
    await store.get_event(*ids, "e1")
    assert time.monotonic() - started < 2
    await store.close()


async def test_pending_operations_are_bounded(tmp_path, ids):
    store = await slow_store(tmp_path / "logs.db", ids)
    store._max_pending = 2
    query = make_query(*ids, search_text="x", timeout_seconds=0.5)
    results = await asyncio.gather(*(store.search(query) for _ in range(5)), return_exceptions=True)
    kinds = sorted(type(r).__name__ for r in results)
    assert kinds == ["QueryTimeout"] * 2 + ["StorageUnavailable"] * 3
    await store.close()


async def test_locked_database_is_unavailable_and_reads_continue(tmp_path, ids):
    path = tmp_path / "logs.db"
    store = open_store(path, busy_timeout_seconds=0.2)
    await store.write_batch([make_event(*ids, "a")])
    with closing(sqlite3.connect(path, isolation_level=None)) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        with pytest.raises(StorageUnavailable):
            await store.write_batch([make_event(*ids, "b")])
        assert await store.get_event(*ids, "a") is not None
        blocker.execute("ROLLBACK")
    assert await store.write_batch([make_event(*ids, "b")]) == 1
    await store.close()


@pytest.mark.parametrize("content", [None, b"this is not a database" * 100])
async def test_unusable_file_is_unavailable_not_poison(tmp_path, ids, content):
    path = tmp_path / "logs.db"
    path.mkdir() if content is None else path.write_bytes(content)
    store = open_store(path)
    for operation in (
        store.ping(),
        store.write_batch([make_event(*ids)]),
        store.search(make_query(*ids)),
    ):
        with pytest.raises(StorageUnavailable):
            await operation
    await store.close()


@pytest.mark.parametrize(
    "change",
    [
        {"attributes": {"n": float("nan")}},
        {"attributes": {"s": "\ud800"}},
        {"attributes": {"s": object()}},
        {"message": "bad \udfff"},
        {"timestamp": datetime(2026, 1, 1)},
    ],
)
async def test_unstorable_data_is_permanent_and_the_batch_is_atomic(tmp_path, ids, change):
    store = open_store(tmp_path / "logs.db")
    with pytest.raises(PermanentStorageError):
        await store.write_batch([make_event(*ids, "good"), make_event(*ids, "bad", **change)])
    assert (await store.search(make_query(*ids))).events == ()
    await store.close()


async def test_expired_row_is_replaced_only_by_a_longer_living_one(tmp_path, ids):
    store = open_store(tmp_path / "logs.db")
    old = make_event(*ids, "x", message="old", expires_at=NOW - timedelta(days=1))
    assert await store.write_batch([old]) == 1
    assert await store.write_batch([old]) == 0  # redelivery of expired data
    assert await store.write_batch([make_event(*ids, "x", message="new")]) == 1
    assert (await store.get_event(*ids, "x")).message == "new"
    await store.close()


async def test_closed_store_refuses_work(tmp_path, ids):
    store = open_store(tmp_path / "logs.db")
    await store.ping()
    await store.close()
    await store.close()
    with pytest.raises(StorageUnavailable):
        await store.ping()
    with pytest.raises(StorageUnavailable):
        await store.write_batch([make_event(*ids)])


async def test_queries_use_the_intended_indexes(tmp_path, ids):
    path = tmp_path / "logs.db"
    store = open_store(path)
    await store.ping()
    cursor = Cursor(timestamp=NOW, event_id="x")
    cases = {
        "logs_time": make_query(*ids, cursor=cursor),
        "logs_service": make_query(*ids, ("service", "equals", "a")),
        "logs_trace": make_query(*ids, ("trace_id", "equals", "a")),
    }
    with closing(sqlite3.connect(path)) as connection:
        connection.create_function("ls_contains", 2, lambda a, b: True)
        for index, query in cases.items():
            sql, params = compile_search(query, 0)
            plan = " ".join(row[3] for row in connection.execute("EXPLAIN QUERY PLAN " + sql, params))
            assert index in plan, plan
            assert "tenant_id=? AND project_id=?" in plan, plan
            assert "TEMP B-TREE" not in plan, plan
        plan = " ".join(
            row[3]
            for row in connection.execute(
                "EXPLAIN QUERY PLAN SELECT rowid FROM logs WHERE expires_us <= ? LIMIT 5", (0,)
            )
        )
        assert "logs_expiry" in plan
    await store.close()


def test_values_never_enter_the_sql_text(ids):
    marker = "zz'; DROP TABLE logs; --"
    query = make_query(
        *ids,
        ("service", "equals", marker),
        ("attributes.a-b.c", "contains", marker),
        ("attributes.x", "in", (marker, 424242)),
        search_text=marker,
        cursor=Cursor(timestamp=NOW, event_id=marker),
    )
    sql, params = compile_search(query, 0)
    for forbidden in ("DROP", "424242", "a-b", str(ids[0])):
        assert forbidden not in sql
    assert sql.count("?") == len(params)


async def test_factory_builds_the_configured_store(tmp_path):
    settings = Settings(
        _env_file=None, env="test", secret_key="x" * 32, store_sqlite_path=str(tmp_path / "l.db")
    )
    store = create_log_store(settings)
    assert isinstance(store, SqliteLogStore)
    await store.ping()
    assert (tmp_path / "l.db").exists()
    await store.close()
    with pytest.raises(ValueError):
        SqliteLogStore(":memory:")


def test_constructor_does_no_io(tmp_path):
    SqliteLogStore(tmp_path / "sub" / "l.db")
    assert not (tmp_path / "sub").exists()


async def test_one_tenant_cannot_starve_other_tenants_or_the_readiness_ping(tmp_path, ids):
    store = open_store(tmp_path / "logs.db", progress_instructions=50)
    quiet = (uuid4(), uuid4())
    await store.write_batch(
        [make_event(*ids, f"n{i}", message="slow") for i in range(1000)]
        + [make_event(*quiet, "q", message="fast")]
    )

    def contains(haystack, needle) -> bool:
        if haystack == "slow":
            time.sleep(0.003)  # about 3 s per scan of the noisy project
        return False

    store._contains = contains
    noisy = make_query(*ids, search_text="x", timeout_seconds=2)
    load = [asyncio.create_task(store.search(noisy)) for _ in range(25)]
    await asyncio.sleep(0.3)
    async with asyncio.timeout(1.0):
        await store.ping()
        assert await store.get_event(*quiet, "q") is not None
        assert (await store.search(make_query(*quiet, search_text="x"))).events == ()
        assert await store.fields(*quiet, NOW - timedelta(days=1), NOW, 10)
    results = await asyncio.gather(*load, return_exceptions=True)
    # The noisy tenant only hurts itself, with errors it can retry.
    assert {type(r) for r in results} <= {QueryTimeout, StorageUnavailable}
    # Every slot was given back.
    assert (await store.search(make_query(*ids, limit=1))).events
    assert store._tenants == {} and set(store._pending.values()) == {0}
    await store.close()


async def test_cancelled_waiting_queries_give_their_slots_back(tmp_path, ids):
    store = await slow_store(tmp_path / "logs.db", ids)
    query = make_query(*ids, search_text="x", timeout_seconds=30)
    tasks = [asyncio.create_task(store.search(query)) for _ in range(6)]
    await asyncio.sleep(0.2)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    async with asyncio.timeout(2):
        assert await store.get_event(*ids, "e1") is not None
    assert store._tenants == {}
    await store.close()


def database_bytes(path: Path) -> bytes:
    files = [path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")]
    return b"".join(file.read_bytes() for file in files if file.exists())


def marked(ids, marker: str, count: int, **changes):
    return [
        make_event(
            *ids, f"{marker}-{i}", message=f"{marker} " * (2000 if i % 7 == 0 else 3),
            service=f"{marker}-svc", trace_id=f"{marker}-trace",
            attributes={"v": marker}, raw_event=f'{{"v":"{marker}"}}', **changes,
        )
        for i in range(count)
    ]


@pytest.mark.parametrize("how", ["delete_project", "purge_expired"])
async def test_deleted_data_is_erased_from_the_database_files(tmp_path, how):
    path = tmp_path / "logs.db"
    store = open_store(path, delete_batch_size=50)
    # Fixed ids: where pages split depends on them.
    ids, other = (UUID(int=11), UUID(int=12)), (UUID(int=21), UUID(int=22))
    soon = NOW + timedelta(hours=1)
    # An open connection keeps SQLite from removing the WAL file by itself.
    with closing(sqlite3.connect(path)) as holder:
        await store.write_batch(marked(other, "KEEPME", 40))
        await store.write_batch(marked(ids, "ERASEME", 300, expires_at=soon))
        await store.write_batch(marked(other, "KEEPTOO", 40))
        holder.execute("SELECT COUNT(*) FROM logs").fetchall()
        assert b"ERASEME" in database_bytes(path)  # negative control
        removed = await (
            store.delete_project(*ids) if how == "delete_project" else store.purge_expired(soon)
        )
        assert removed == 300
        data = database_bytes(path)
        assert b"ERASEME" not in data
        assert str(ids[1]).encode() not in data
        assert b"KEEPME" in data and b"KEEPTOO" in data
    await store.close()


async def test_no_stale_copies_remain_after_deleting_interleaved_data(tmp_path):
    """Rebalancing leaves copies in live pages that secure_delete does not reach."""
    rng = random.Random(3)  # a seed for which that is known to happen
    path = tmp_path / "logs.db"
    store = open_store(path)
    tenants = [(UUID(int=rng.getrandbits(128)), UUID(int=rng.getrandbits(128))) for _ in range(4)]
    for _ in range(25):
        batch = []
        for _ in range(40):
            tenant = rng.choice(tenants)
            marker = "ERASEME" if tenant == tenants[0] else "KEEPME"
            batch.append(
                make_event(
                    *tenant, f"{marker}-{rng.random()}",
                    message=f"{marker} " * rng.choice([1, 5, 60, 600]),
                    service=f"{marker}-{rng.randint(0, 30)}",
                    trace_id=f"{marker}-{rng.random()}", attributes={marker: marker},
                )
            )
        await store.write_batch(batch)
    removed = await store.delete_project(*tenants[0])
    assert removed > 0
    data = database_bytes(path)
    assert b"ERASEME" not in data and b"KEEPME" in data
    assert str(tenants[0][1]).encode() not in data
    for tenant in tenants[1:]:
        assert (await store.search(make_query(*tenant, limit=1))).events
    await store.close()


async def test_a_blocked_vacuum_does_not_fail_deletion_and_is_retried(tmp_path, ids):
    path = tmp_path / "logs.db"
    store = open_store(path, busy_timeout_seconds=0.2, delete_batch_size=1000)
    await store.write_batch(marked(ids, "ERASEME", 20))
    original = store._maintain
    failing = True

    async def maintain(statement):
        if failing and statement == "VACUUM":
            raise StorageUnavailable("disk full")
        return await original(statement)

    store._maintain = maintain
    assert await store.delete_project(*ids) == 20
    assert store._vacuum_due
    failing = False
    assert await store.delete_project(*ids) == 0
    assert not store._vacuum_due and b"ERASEME" not in database_bytes(path)
    await store.close()


async def test_a_long_reader_delays_erasure_until_a_later_pass(tmp_path, ids):
    path = tmp_path / "logs.db"
    store = open_store(path, busy_timeout_seconds=0.2)
    await store.write_batch(marked(ids, "ERASEME", 20))
    with closing(sqlite3.connect(path, isolation_level=None)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM logs").fetchone()
        # The deletion itself still succeeds and the rows are gone for readers.
        assert await store.delete_project(*ids) == 20
        assert await store.get_event(*ids, "ERASEME-1") is None
        assert b"ERASEME" in database_bytes(path)  # the documented limit
        reader.execute("COMMIT")
        assert await store.delete_project(*ids) == 0  # the deletion worker's later pass
        assert b"ERASEME" not in database_bytes(path)
    await store.close()
