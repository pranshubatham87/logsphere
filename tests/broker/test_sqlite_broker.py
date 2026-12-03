import asyncio
import sqlite3
import subprocess
import sys
import threading
from collections import defaultdict
from pathlib import Path

import pytest

from logsphere.broker import create_broker
from logsphere.broker.limits import TenantBacklogFull
from logsphere.broker.sqlite import BrokerConfigError, SqliteBroker, partition_for
from logsphere.common.config import Settings
from logsphere.contracts.errors import BrokerUnavailable, StaleOwner
from logsphere.contracts.ports import Broker, BrokerMessage

ROOT = str(Path(__file__).resolve().parents[2])
GROUP = "processing"


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
async def make(tmp_path):
    brokers: list[SqliteBroker] = []

    def build(**overrides) -> SqliteBroker:
        options = {"partitions": 4, "max_backlog": 10_000, "lease_seconds": 30.0, **overrides}
        broker = SqliteBroker(tmp_path / "broker.db", **options)
        brokers.append(broker)
        return broker

    yield build
    for broker in brokers:
        await broker.close()


async def take(broker, consumer="c1", group=GROUP, limit=1_000):
    return await broker.consume(group, consumer, max_messages=limit, wait_seconds=0)


def ids(messages):
    return [(m.partition, m.offset) for m in messages]


# ---- Basics ------------------------------------------------------------------


async def test_factory_returns_the_port(tmp_path):
    settings = Settings(
        _env_file=None,
        env="test",
        secret_key="x" * 32,
        broker_sqlite_path=str(tmp_path / "nested" / "b.db"),
    )
    broker = create_broker(settings)
    try:
        assert isinstance(broker, Broker)
        await broker.ping()
        assert (await broker.publish("k", b"v")).offset == 0
        assert broker.max_message_bytes > settings.max_request_bytes
        assert broker.max_tenant_backlog == settings.broker_max_backlog_messages // 2
    finally:
        await broker.close()


async def test_same_key_same_partition_in_publish_order(make):
    broker = make()
    acks = [await broker.publish("tenant:project", str(i).encode()) for i in range(20)]
    assert {a.partition for a in acks} == {partition_for("tenant:project", 4)}
    assert [a.offset for a in acks] == list(range(20))
    messages = await take(broker)
    assert [m.value for m in messages] == [str(i).encode() for i in range(20)]
    assert all(m.delivery_count == 1 and m.generation >= 1 for m in messages)


async def test_key_hash_is_stable_across_interpreters():
    keys = ["a", "tenant:project", "ünïcode"]
    code = (
        f"import sys; sys.path.insert(0, {ROOT!r}); "
        "from logsphere.broker.sqlite import partition_for; "
        f"print([partition_for(k, 64) for k in {keys!r}])"
    )
    outputs = {
        subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
            env={**__import__("os").environ, "PYTHONHASHSEED": seed},
        ).stdout.strip()
        for seed in ("1", "2")
    }
    assert outputs == {str([partition_for(k, 64) for k in keys])}


async def test_connection_uses_wal_and_full_sync(make):
    broker = make()
    await broker.ping()
    mode, sync = await broker._run(
        lambda c: (
            c.execute("PRAGMA journal_mode").fetchone()[0],
            c.execute("PRAGMA synchronous").fetchone()[0],
        )
    )
    assert (mode, sync) == ("wal", 2)


async def test_other_partition_count_is_refused(make):
    first = make(partitions=4)
    await first.publish("k", b"v")
    other = make(partitions=8)
    with pytest.raises(BrokerConfigError):
        await other.publish("k", b"v")
    assert await first.lag(GROUP) == 1


async def test_memory_database_and_oversize_message_are_refused(make):
    with pytest.raises(ValueError):
        SqliteBroker(":memory:", partitions=1, max_backlog=1, lease_seconds=1)
    broker = make(max_message_bytes=10)
    with pytest.raises(BrokerUnavailable):
        await broker.publish("k", b"x" * 11)
    assert await broker.lag(GROUP) == 0


# ---- Commit, cleanup, backlog -------------------------------------------------


async def test_uncommitted_messages_come_back_and_commit_is_monotonic(make):
    broker = make(partitions=1)
    for i in range(5):
        await broker.publish("k", str(i).encode())
    first = await take(broker)
    again = await take(broker)
    assert ids(first) == ids(again)
    assert [m.delivery_count for m in again] == [2] * 5
    assert await broker.lag(GROUP) == 5

    await broker.commit(GROUP, "c1", again[2])
    await broker.commit(GROUP, "c1", again[0])  # older: must not move back
    assert await broker.lag(GROUP) == 2
    rest = await take(broker)
    assert [m.offset for m in rest] == [3, 4]
    assert [m.delivery_count for m in rest] == [3, 3]


async def test_commit_of_an_unpublished_offset_is_refused(make):
    broker = make(partitions=1)
    await broker.publish("k", b"v")
    message = (await take(broker))[0]
    with pytest.raises(ValueError):
        await broker.commit(GROUP, "c1", message.model_copy(update={"offset": 5}))
    assert await broker.lag(GROUP) == 1


async def test_progress_survives_restart_and_offsets_are_not_reused(make):
    broker = make(partitions=1)
    for i in range(3):
        await broker.publish("k", str(i).encode())
    messages = await take(broker)
    await broker.commit(GROUP, "c1", messages[-1])
    rows = await broker._run(lambda c: c.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
    assert rows == 0  # committed by every group, so cleaned up
    await broker.close()

    reopened = make(partitions=1)
    assert (await reopened.publish("k", b"next")).offset == 3
    after = await take(reopened)
    assert [(m.offset, m.value) for m in after] == [(3, b"next")]


async def test_cleanup_waits_for_the_slowest_group(make):
    broker = make(partitions=1)
    for i in range(3):
        await broker.publish("k", str(i).encode())
    fast = await take(broker, group="fast")
    await take(broker, group="slow")
    await broker.commit("fast", "c1", fast[-1])
    assert await broker.lag("fast") == 0
    assert await broker.lag("slow") == 3
    assert [m.value for m in await take(broker, group="slow")] == [b"0", b"1", b"2"]


async def test_group_joining_late_starts_at_oldest_retained(make):
    broker = make(partitions=1)
    for i in range(4):
        await broker.publish("k", str(i).encode())
    early = await take(broker, group="early")
    await broker.commit("early", "c1", early[1])
    assert await broker.lag("late") == 2  # asking does not create the group
    late = await take(broker, group="late")
    assert [m.offset for m in late] == [2, 3]


async def test_deleting_a_retired_group_frees_the_backlog(make):
    broker = make(partitions=1, max_backlog=3)
    for i in range(3):
        await broker.publish("k", str(i).encode())
    live = await take(broker, group="live")
    await take(broker, group="retired")
    await broker.commit("live", "c1", live[-1])
    with pytest.raises(BrokerUnavailable):
        await broker.publish("k", b"blocked")
    await broker.delete_group("retired")
    assert (await broker.publish("k", b"next")).offset == 3
    assert await broker.lag("live") == 1
    # Removing the last group keeps what is left.
    await broker.delete_group("live")
    assert [m.offset for m in await take(broker, group="new")] == [3]


async def test_backlog_is_bounded_across_instances(make):
    a, b = make(max_backlog=5), make(max_backlog=5)
    results = await asyncio.gather(
        *((a if i % 2 else b).publish(f"k{i}", b"v") for i in range(20)), return_exceptions=True
    )
    accepted = [r for r in results if not isinstance(r, Exception)]
    assert len(accepted) == 5
    assert all(isinstance(r, BrokerUnavailable) for r in results if r not in accepted)
    messages = await take(a)
    for message in messages:
        await a.commit(GROUP, "c1", message)
    await b.publish("again", b"v")
    assert await a.lag(GROUP) == 1


async def test_max_messages_does_not_starve_a_partition(make):
    broker = make(partitions=2)
    keys: dict[int, str] = {}
    i = 0
    while len(keys) < 2:
        keys.setdefault(partition_for(f"k{i}", 2), f"k{i}")
        i += 1
    for _ in range(50):
        await broker.publish(keys[0], b"hot")
    await broker.publish(keys[1], b"quiet")
    # Nothing is committed: a stuck hot partition must not hide the quiet one.
    seen = set()
    for _ in range(2):
        seen.update(m.value for m in await take(broker, limit=1))
    assert seen == {b"hot", b"quiet"}
    batch = await take(broker, limit=10)
    assert len(batch) == 10 and b"quiet" in {m.value for m in batch}


# ---- Per-tenant share of the backlog ----------------------------------------


async def test_one_tenant_is_capped_even_with_concurrent_instances(make):
    a, b = (make(max_backlog=20, max_tenant_share=0.25) for _ in range(2))
    results = await asyncio.gather(
        *((a if i % 2 else b).publish(f"noisy:project{i}", b"v") for i in range(30)),
        return_exceptions=True,
    )
    refused = [r for r in results if isinstance(r, BaseException)]
    assert len(results) - len(refused) == 5
    assert all(isinstance(r, TenantBacklogFull) for r in refused)
    assert refused[0].status == 429 and refused[0].retry_after > 0
    await a.publish("quiet:p", b"v")
    await b.publish("noisy-but-different:p", b"v")
    assert await a.lag(GROUP) == 7


async def test_tenant_share_is_freed_by_commit_only_when_all_groups_finished(make):
    broker = make(partitions=1, max_backlog=4, max_tenant_share=0.5)
    for _ in range(2):
        await broker.publish("t:p", b"v")
    first = await take(broker, group="a")
    await take(broker, group="b")
    await broker.commit("a", "c1", first[-1])
    with pytest.raises(TenantBacklogFull):
        await broker.publish("t:p", b"v")
    await broker.delete_group("b")
    await broker.publish("t:p", b"v")
    rows = await broker._run(lambda c: c.execute("SELECT * FROM tenant_backlog").fetchall())
    assert rows == [("t", 1)]


async def test_full_backlog_still_reports_unavailable(make):
    broker = make(max_backlog=4, max_tenant_share=0.5)
    for tenant in ("a", "a", "b", "b"):
        await broker.publish(f"{tenant}:p", b"v")
    with pytest.raises(BrokerUnavailable):
        await broker.publish("c:p", b"v")


async def test_counts_are_rebuilt_for_a_file_that_had_none(make):
    old = make(max_backlog=10)
    for i in range(3):
        await old.publish(f"t:p{i}", b"v")
    await old.publish("no-separator", b"v")

    def strip(conn):
        for statement in (
            "DROP TRIGGER tenant_backlog_add",
            "DROP TRIGGER tenant_backlog_remove",
            "DROP TABLE tenant_backlog",
        ):
            conn.execute(statement)

    await old._run(strip)
    await old.close()
    broker = make(max_backlog=10, max_tenant_share=0.3)
    with pytest.raises(TenantBacklogFull):
        await broker.publish("t:p", b"v")
    rows = await broker._run(
        lambda c: c.execute("SELECT * FROM tenant_backlog ORDER BY tenant").fetchall()
    )
    assert rows == [("no-separator", 1), ("t", 3)]


@pytest.mark.parametrize("share", [0, -1, 1.5])
async def test_invalid_tenant_share_is_refused(tmp_path, share):
    with pytest.raises(ValueError):
        SqliteBroker(
            tmp_path / "b.db",
            partitions=1,
            max_backlog=1,
            lease_seconds=1,
            max_tenant_share=share,
        )


# ---- Deleted data -------------------------------------------------------------

CANARY = b"customer-canary-7f3a91"


def on_disk(tmp_path, suffix="") -> bytes:
    path = tmp_path / f"broker.db{suffix}"
    return path.read_bytes() if path.exists() else b""


async def fill_and_delete(broker) -> None:
    # Small rows and values spanning overflow pages, committed and dead lettered.
    for size in (1, 10, 2_000):
        await broker.publish("k", CANARY * size)
    messages = await take(broker)
    await broker.dead_letter(GROUP, "c1", messages[0], "bad")
    await broker.commit(GROUP, "c1", messages[-1])
    await broker.purge_dead_letters(older_than=float("inf"))


async def test_deleted_data_leaves_the_database_and_wal(make, tmp_path):
    broker = make(partitions=1)
    await fill_and_delete(broker)
    # The broker is still open, as in production.
    assert CANARY not in on_disk(tmp_path)
    assert CANARY not in on_disk(tmp_path, "-wal")


async def test_without_secure_delete_the_data_would_remain(make, tmp_path):
    broker = make(partitions=1)
    await broker._run(lambda c: c.execute("PRAGMA secure_delete=OFF").fetchall())
    await fill_and_delete(broker)
    assert CANARY in on_disk(tmp_path)  # so the test above can fail


async def test_wal_keeps_deleted_data_while_a_reader_blocks_truncation(make, tmp_path):
    broker = make(partitions=1, busy_timeout_seconds=0.1)
    await broker.publish("k", CANARY)
    reader = sqlite3.connect(tmp_path / "broker.db", isolation_level=None)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT * FROM messages").fetchall()
        message = (await take(broker))[0]
        await broker.commit(GROUP, "c1", message)
        assert await broker.truncate_wal() is False
        assert CANARY in on_disk(tmp_path, "-wal")  # the documented limit
    finally:
        reader.close()
    assert await broker.truncate_wal() is True
    assert CANARY not in on_disk(tmp_path) + on_disk(tmp_path, "-wal")


# ---- Ownership, leases, fencing ----------------------------------------------


async def test_second_consumer_gets_half_after_owner_polls(make):
    a, b = make(), make()
    for i in range(40):
        await a.publish(f"k{i}", b"v")
    first = await take(a, "a")
    assert {m.partition for m in first} == {0, 1, 2, 3}
    assert await take(b, "b") == []  # still owned: never two owners
    kept = {m.partition for m in await take(a, "a")}
    gained = {m.partition for m in await take(b, "b")}
    assert len(kept) == len(gained) == 2
    assert kept.isdisjoint(gained) and kept | gained == {0, 1, 2, 3}

    moved = next(m for m in first if m.partition in gained)
    with pytest.raises(StaleOwner):
        await a.commit(GROUP, "a", moved)
    with pytest.raises(StaleOwner):
        await a.dead_letter(GROUP, "a", moved, "late")
    assert await a.dead_letters(GROUP) == []
    assert await a.lag(GROUP) == 40


async def test_slow_consumer_may_commit_until_someone_takes_over(make):
    clock = Clock()
    a, b = make(clock=clock, partitions=1), make(clock=clock, partitions=1)
    for i in range(3):
        await a.publish("k", str(i).encode())
    old = await take(a, "a")
    clock.now += 31  # lease expired, nobody else has asked
    await a.commit(GROUP, "a", old[0])

    clock.now += 31
    taken = await take(b, "b")
    assert [m.offset for m in taken] == [1, 2]
    assert taken[0].generation > old[0].generation
    assert taken[0].delivery_count == 2
    with pytest.raises(StaleOwner):
        await a.commit(GROUP, "a", old[2])
    assert await a.lag(GROUP) == 2
    await b.commit(GROUP, "b", taken[-1])
    assert await a.lag(GROUP) == 0


async def test_unexpired_lease_is_not_taken_and_commit_renews_it(make):
    clock = Clock()
    a, b = make(clock=clock, partitions=1), make(clock=clock, partitions=1)
    for i in range(3):
        await a.publish("k", str(i).encode())
    messages = await take(a, "a")
    clock.now += 20
    await a.commit(GROUP, "a", messages[0])
    clock.now += 20  # 40s after consume, 20s after the commit
    assert await take(b, "b") == []
    await a.commit(GROUP, "a", messages[1])


async def test_old_generation_is_rejected_after_the_same_consumer_reacquires(make):
    broker = make(partitions=1)
    await broker.publish("k", b"v")
    old = (await take(broker))[0]
    await broker.release(GROUP, "c1")
    with pytest.raises(StaleOwner):
        await broker.commit(GROUP, "c1", old)
    new = (await take(broker))[0]
    assert new.generation > old.generation
    with pytest.raises(StaleOwner):
        await broker.commit(GROUP, "c1", old)
    await broker.commit(GROUP, "c1", new)


async def test_release_hands_over_immediately(make):
    a, b = make(), make()
    for i in range(20):
        await a.publish(f"k{i}", b"v")
    await take(a, "a")
    await take(b, "b")
    await a.release(GROUP, "a")
    assert len(await take(b, "b")) == 20


async def test_dead_consumer_partitions_are_recovered(make):
    clock = Clock()
    brokers = [make(clock=clock) for _ in range(3)]
    for i in range(40):
        await brokers[0].publish(f"k{i}", b"v")
    for _ in range(3):
        for index, broker in enumerate(brokers):
            await take(broker, f"c{index}")
    clock.now += 20
    await take(brokers[0], "c0")
    clock.now += 11  # c1 and c2 are now dead
    assert len(await take(brokers[0], "c0")) == 40


async def test_more_consumers_than_partitions(make):
    brokers = [make(partitions=2) for _ in range(3)]
    for i in range(20):
        await brokers[0].publish(f"k{i}", b"v")
    for _ in range(3):
        results = [await take(b, f"c{i}") for i, b in enumerate(brokers)]
    owners = [sorted({m.partition for m in r}) for r in results]
    assert owners == [[0], [1], []]


# ---- Dead letters -------------------------------------------------------------


async def test_dead_letter_stores_and_commits_together(make):
    broker = make(partitions=1)
    await broker.publish("k", b"poison")
    await broker.publish("k", b"good")
    first = (await take(broker))[0]
    await broker.dead_letter(GROUP, "c1", first, "invalid_envelope" + "x" * 1_000)
    await broker.dead_letter(GROUP, "c1", first, "invalid_envelope")  # retried
    letters = await broker.dead_letters(GROUP)
    assert [(d.offset, d.value, d.key) for d in letters] == [(0, b"poison", "k")]
    assert len(letters[0].reason) == 500
    assert [m.value for m in await take(broker)] == [b"good"]
    assert await broker.purge_dead_letters(older_than=letters[0].dead_at + 1) == 1


async def test_full_dead_letter_store_keeps_the_message(make):
    broker = make(partitions=1, max_dead_letters=1)
    await broker.publish("k", b"one")
    await broker.publish("k", b"two")
    one, two = await take(broker)
    await broker.dead_letter(GROUP, "c1", one, "bad")
    with pytest.raises(BrokerUnavailable):
        await broker.dead_letter(GROUP, "c1", two, "bad")
    assert await broker.lag(GROUP) == 1
    assert [m.value for m in await take(broker)] == [b"two"]


async def test_failure_inside_dead_letter_rolls_everything_back(make):
    broker = make(partitions=1)
    await broker.publish("k", b"v")
    message = (await take(broker))[0]
    await broker._run(
        lambda c: c.execute(
            "CREATE TRIGGER boom BEFORE DELETE ON messages "
            "BEGIN SELECT RAISE(ABORT, 'boom'); END"
        )
    )
    with pytest.raises(BrokerUnavailable):
        await broker.dead_letter(GROUP, "c1", message, "bad")
    assert await broker.dead_letters(GROUP) == []
    assert await broker.lag(GROUP) == 1


# ---- Waiting, cancellation, overload -------------------------------------------


async def test_waiting_consume_returns_when_a_message_arrives(make):
    a, b = make(), make()
    waiting = asyncio.create_task(a.consume(GROUP, "c1", max_messages=1, wait_seconds=10))
    await asyncio.sleep(0.05)
    assert not waiting.done()
    await b.publish("k", b"v")
    assert [m.value for m in await asyncio.wait_for(waiting, 5)] == [b"v"]


async def test_release_ends_a_waiting_consume_without_rejoining(make):
    broker = make()
    waiting = asyncio.create_task(broker.consume(GROUP, "c1", max_messages=1, wait_seconds=10))
    await asyncio.sleep(0.05)
    await broker.release(GROUP, "c1")
    assert await asyncio.wait_for(waiting, 5) == []
    members = await broker._run(lambda c: c.execute("SELECT COUNT(*) FROM members").fetchone()[0])
    assert members == 0


async def test_cancelled_calls_leave_the_broker_usable(make):
    broker = make(partitions=1)
    waiting = asyncio.create_task(broker.consume(GROUP, "c1", max_messages=1, wait_seconds=10))
    await asyncio.sleep(0.05)
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    publishes = [asyncio.create_task(broker.publish("k", str(i).encode())) for i in range(50)]
    await asyncio.sleep(0)
    for task in publishes[::2]:
        task.cancel()
    results = await asyncio.gather(*publishes, return_exceptions=True)
    acknowledged = {r.offset for r in results if not isinstance(r, BaseException)}
    stored = await take(broker)
    # Every acknowledgement is real; a cancelled publish may or may not be stored.
    assert acknowledged <= {m.offset for m in stored}
    assert [m.offset for m in stored] == list(range(len(stored)))
    assert broker._pending == 0


async def test_locked_database_fails_without_blocking_the_loop(make, tmp_path):
    broker = make(busy_timeout_seconds=0.3, max_pending_operations=2)
    await broker.ping()
    blocker = sqlite3.connect(tmp_path / "broker.db", isolation_level=None)
    blocker.execute("BEGIN IMMEDIATE")
    ticks = 0

    async def tick():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    ticker = asyncio.create_task(tick())
    try:
        results = await asyncio.gather(
            *(broker.publish("k", b"v") for _ in range(5)), return_exceptions=True
        )
    finally:
        ticker.cancel()
        blocker.execute("ROLLBACK")
        blocker.close()
    assert all(isinstance(r, BrokerUnavailable) for r in results)
    assert sum("overloaded" in r.message for r in results) == 3
    assert ticks >= 10
    assert await broker.lag(GROUP) == 0
    await broker.publish("k", b"v")


async def test_closed_broker_refuses_and_close_is_repeatable(make):
    broker = make()
    await broker.publish("k", b"v")
    await broker.close()
    await broker.close()
    with pytest.raises(BrokerUnavailable):
        await broker.publish("k", b"v")
    with pytest.raises(BrokerUnavailable):
        await broker.ping()


async def test_unusable_path_is_unavailable_not_a_crash(tmp_path):
    (tmp_path / "broker.db").write_bytes(b"this is not a database" * 100)
    broker = SqliteBroker(tmp_path / "broker.db", partitions=1, max_backlog=1, lease_seconds=1)
    try:
        with pytest.raises(BrokerUnavailable) as caught:
            await broker.publish("k", b"v")
        assert str(tmp_path) not in caught.value.message
    finally:
        await broker.close()


# ---- Concurrency across instances, threads and processes -----------------------


async def test_many_instances_initialize_one_new_file(make):
    brokers = [make() for _ in range(8)]
    acks = await asyncio.gather(*(b.publish("same", b"v") for b in brokers))
    assert sorted(a.offset for a in acks) == list(range(8))


def test_producers_on_threads_get_unique_contiguous_offsets(tmp_path):
    results: list[tuple[int, int, str]] = []
    errors: list[Exception] = []

    def produce(worker: int) -> None:
        async def run() -> None:
            broker = SqliteBroker(
                tmp_path / "b.db",
                partitions=4,
                max_backlog=10_000,
                lease_seconds=30,
                busy_timeout_seconds=30,
            )
            try:
                for i in range(40):
                    key = f"w{worker}-k{i % 3}"
                    ack = await broker.publish(key, f"{key}:{i:03d}".encode())
                    results.append((ack.partition, ack.offset, f"{key}:{i:03d}"))
            finally:
                await broker.close()

        try:
            asyncio.run(run())
        except Exception as exc:  # reported by the main thread
            errors.append(exc)

    threads = [threading.Thread(target=produce, args=(n,)) for n in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(50)
    assert not errors
    assert len(results) == 200
    by_partition: dict[int, list[int]] = defaultdict(list)
    for partition, offset, _ in results:
        by_partition[partition].append(offset)
    for offsets in by_partition.values():
        assert sorted(offsets) == list(range(len(offsets)))
    by_key: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for _, offset, value in results:
        by_key[value.split(":")[0]].append((value, offset))
    for entries in by_key.values():
        assert [o for _, o in sorted(entries)] == sorted(o for _, o in entries)


async def test_competing_consumers_process_everything_without_overlap(make):
    producer = make(partitions=8)
    consumers = [make(partitions=8) for _ in range(3)]
    total = 150
    processed: list[bytes] = []
    done = asyncio.Event()

    async def produce():
        for i in range(total):
            await producer.publish(f"k{i % 20}", str(i).encode())

    async def work(index, broker):
        name = f"c{index}"
        while not done.is_set():
            for message in await broker.consume(GROUP, name, max_messages=7, wait_seconds=0.05):
                try:
                    await broker.commit(GROUP, name, message)
                except StaleOwner:
                    continue
                # Recorded only when the commit was accepted.
                processed.append(message.value)
            if len(processed) >= total:
                done.set()

    await asyncio.wait_for(
        asyncio.gather(produce(), *(work(i, b) for i, b in enumerate(consumers))), 50
    )
    assert sorted(processed, key=int) == [str(i).encode() for i in range(total)]
    assert await producer.lag(GROUP) == 0


_PRODUCER = """
import asyncio, sys
sys.path.insert(0, {root!r})
from logsphere.broker.sqlite import SqliteBroker

async def main(path, name, count):
    broker = SqliteBroker(path, partitions=4, max_backlog=100000, lease_seconds=30,
                          busy_timeout_seconds=30)
    i = 0
    while i < count:
        value = f"{{name}}-{{i}}"
        ack = await broker.publish(f"{{name}}-{{i % 5}}", value.encode())
        print(value, ack.partition, ack.offset, flush=True)
        i += 1
    await broker.close()

asyncio.run(main(sys.argv[1], sys.argv[2], int(sys.argv[3])))
"""


def _spawn(path: Path, name: str, count: int) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c", _PRODUCER.format(root=ROOT), str(path), name, str(count)],
        stdout=subprocess.PIPE,
        text=True,
    )


async def test_producer_processes_share_one_file(make, tmp_path):
    processes = [_spawn(tmp_path / "broker.db", name, 50) for name in ("p1", "p2")]
    try:
        outputs = [p.communicate(timeout=50)[0] for p in processes]
    finally:
        for p in processes:
            p.kill()
    assert [p.returncode for p in processes] == [0, 0]
    acked = [line.split() for out in outputs for line in out.splitlines()]
    assert len(acked) == 100
    assert len({(p, o) for _, p, o in acked}) == 100
    messages = await take(make())
    assert {(m.value.decode(), str(m.partition), str(m.offset)) for m in messages} == {
        tuple(a) for a in acked
    }


async def test_acknowledged_messages_survive_a_killed_process(make, tmp_path):
    process = _spawn(tmp_path / "broker.db", "crash", 1_000_000)
    acked: list[list[str]] = []
    try:
        for _ in range(60):
            line = process.stdout.readline()
            assert line, "producer stopped early"
            acked.append(line.split())
    finally:
        process.kill()  # no shutdown code runs
        rest = process.communicate(timeout=30)[0]
    # Lines already printed were acknowledged too; a cut-off last line is ignored.
    acked += [line.split() for line in rest.split("\n")[:-1] if line]

    broker = make()
    messages = await broker.consume(GROUP, "c1", max_messages=10_000, wait_seconds=0)
    stored = {(m.value.decode(), str(m.partition), str(m.offset)) for m in messages}
    assert {tuple(a) for a in acked} <= stored
    for partition in range(4):
        offsets = [m.offset for m in messages if m.partition == partition]
        assert offsets == list(range(len(offsets)))
    assert len(messages) < 10_000
    await broker.publish("after", b"crash")


def test_message_type_is_from_the_contract():
    assert BrokerMessage(partition=0, offset=0, key="k", value=b"v").delivery_count == 1
