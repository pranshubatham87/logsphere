"""Usage metering inside the worker: never costs log data, counts each batch once."""

import asyncio
import json
import random
import sqlite3
import time
from datetime import timedelta

import pytest
from prometheus_client import REGISTRY

from logsphere.broker.sqlite import SqliteBroker
from logsphere.contracts.errors import StaleOwner, Unavailable
from logsphere.contracts.models import ProjectStatus
from logsphere.contracts.ports import PROCESSING_GROUP, BrokerMessage, UsageRecorder
from logsphere.processing.worker import ProcessingWorker
from logsphere.usage.recorder import SqlUsageRecorder
from tests.processing.fakes import NOW, FakeBroker, encode, envelope
from tests.processing.test_worker import World as BaseWorld
from tests.usage.helpers import hourly, open_database, seed_project, total, url_for  # noqa: F401


class Crash(BaseException):
    """A process dying: not an Exception, so nothing in the worker may swallow it."""


def usage_metric(outcome: str) -> float:
    return REGISTRY.get_sample_value("logsphere_processing_usage_total", {"outcome": outcome}) or 0.0


class FakeUsage:
    """Counts like the real thing (idempotent per batch) with switchable failures."""

    def __init__(self) -> None:
        self.seen: dict[tuple, tuple[int, int, object]] = {}
        self.calls: list[str] = []
        self.error: BaseException | None = None
        self.delay = 0.0
        self.on_call = None

    async def record_batch(self, *, tenant_id, project_id, batch_id, events, byte_count, at):
        self.calls.append(batch_id)
        if self.on_call:
            await self.on_call(batch_id)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        self.seen.setdefault((project_id, batch_id), (events, byte_count, at))

    def totals(self) -> tuple[int, int]:
        return sum(v[0] for v in self.seen.values()), sum(v[1] for v in self.seen.values())


class World(BaseWorld):
    def __init__(self, tmp_path, **kw) -> None:
        super().__init__(tmp_path, **kw)
        self.usage = FakeUsage()

    def worker(self, name="w1", **options) -> ProcessingWorker:
        options.setdefault("usage", self.usage)
        return super().worker(name, **options)

    def send_data(self, *datas, partition=0, **changes) -> str:
        key, value = encode(envelope(self.tenant, self.project, *datas, **changes))
        self.broker.append(partition, key, value)
        return json.loads(value)["batch_id"]


@pytest.fixture
async def world(tmp_path):
    instance = World(tmp_path)
    yield instance
    await instance.store.close()


def compact(data) -> int:
    return len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


async def test_it_is_a_usage_recorder():
    assert isinstance(FakeUsage(), UsageRecorder)


async def test_batches_are_counted_with_documented_bytes_and_received_at(world):
    first = {"message": "héllo wörld ✓", "n": 1}  # non ASCII: bytes are UTF-8, not escapes
    second = {"message": "b", "nested": {"a": [1, 2, {"b": None}]}}
    third = {"message": "c"}
    batch1 = world.send_data(first, second, partition=0)
    batch2 = world.send_data(third, partition=1)
    assert await world.worker().run_once() == 2
    assert world.usage.seen[(world.project, batch1)] == (
        2, compact(first) + compact(second), NOW
    )
    assert world.usage.seen[(world.project, batch2)] == (1, compact(third), NOW)
    assert compact(first) != len(json.dumps(first).encode())  # the definition is not json.dumps default


async def test_usage_is_recorded_after_the_store_write_and_before_the_commit(world):
    world.send("m")
    seen = {}

    async def at_record(batch_id):
        seen["stored"] = await world.stored()
        seen["position"] = world.broker.position(0)

    world.usage.on_call = at_record
    assert await world.worker().run_once() == 1
    assert seen == {"stored": ["m"], "position": 0}
    assert world.broker.position(0) == 1


async def test_without_a_recorder_nothing_changes(world):
    world.send("m")
    assert await world.worker(usage=None).run_once() == 1
    assert world.usage.calls == []


async def test_dropped_inactive_project_and_poison_are_not_counted(world):
    gone = world.other_project(ProjectStatus.PENDING_DELETION)
    key, value = encode(envelope(*gone, {"message": "x"}))
    world.broker.append(1, key, value)
    world.broker.append(2, f"{world.tenant}:{world.project}", b"not json")
    assert await world.worker().run_once() == 1  # the inactive one; poison waits
    assert world.usage.calls == []
    assert await world.stored(gone) == []


async def test_project_deleted_between_prepare_and_write_is_not_counted(world):
    world.send("m")
    original = world.directory.get_project_state
    calls = {"n": 0}

    async def flip(tenant, project):
        calls["n"] += 1
        if calls["n"] >= 2:  # the lookup right before the write
            world.directory.add(tenant, project, ProjectStatus.PENDING_DELETION)
        return await original(tenant, project)

    world.directory.get_project_state = flip
    assert await world.worker().run_once() == 1
    assert world.usage.calls == [] and await world.stored() == []


# -- crash and redelivery ------------------------------------------------------------------


async def test_crash_between_store_write_and_usage_record_counts_once_after_restart(world):
    batch = world.send_data({"message": "m"}, {"message": "n"})
    world.usage.error = Crash()
    with pytest.raises(Crash):
        await world.worker("w1").run_once()
    assert world.broker.position(0) == 0  # not committed: it will be redelivered
    assert await world.stored() == ["m", "n"]  # the data is already durable
    assert world.usage.seen == {}

    world.usage.error = None
    world.broker.owners.clear()  # the dead process's lease has expired
    assert await world.worker("w2").run_once() == 1
    assert world.usage.seen[(world.project, batch)][0] == 2
    assert world.usage.totals() == (2, world.usage.totals()[1])
    assert await world.stored() == ["m", "n"]  # the store ignored the repeat
    assert world.broker.position(0) == 1


async def test_crash_between_usage_record_and_commit_does_not_double_count(world):
    world.send("m")
    original = world.broker.commit

    async def crash(*args):
        raise Crash()

    world.broker.commit = crash
    with pytest.raises(Crash):
        await world.worker("w1").run_once()
    assert len(world.usage.seen) == 1 and world.broker.position(0) == 0
    world.broker.commit = original
    world.broker.owners.clear()
    assert await world.worker("w2").run_once() == 1
    assert world.usage.calls == [world.usage.calls[0]] * 2  # delivered twice ...
    assert len(world.usage.seen) == 1 and world.usage.totals()[0] == 1  # ... counted once


async def test_stale_owner_redelivery_to_another_worker_counts_once(world):
    world.send("m")
    one = world.worker("w1")
    original = world.broker.commit

    async def lose_ownership(group, consumer, message):
        world.broker.steal(group, message.partition, "w2")
        await original(group, consumer, message)  # now raises StaleOwner

    world.broker.commit = lose_ownership
    assert await one.run_once() == 0
    world.broker.commit = original
    assert await world.worker("w2").run_once() == 1
    assert world.usage.totals()[0] == 1 and len(world.usage.calls) == 2


async def test_the_same_envelope_published_twice_is_counted_once(world):
    key, value = encode(envelope(world.tenant, world.project, {"message": "m"}, batch_id="dup"))
    world.broker.append(0, key, value)
    world.broker.append(0, key, value)
    assert await world.worker().run_once() == 2
    assert world.usage.totals()[0] == 1 and await world.stored() == ["m"]


# -- usage outage never costs log data ------------------------------------------------------


async def test_usage_outage_still_stores_and_commits_everything(world):
    world.usage.error = Unavailable("usage db down")
    batches = [world.send_data({"message": f"m{i}"}, partition=i % 3) for i in range(6)]
    before = usage_metric("buffered")
    worker = world.worker()
    assert await worker.run_once() == 6
    assert worker.usage_pending == 6
    assert await world.stored() == [f"m{i}" for i in range(6)]
    assert [world.broker.position(p) for p in range(3)] == [2, 2, 2]
    assert world.broker.dead == []
    assert usage_metric("buffered") - before == 6
    assert len(batches) == 6 and len(world.usage.calls) == 1  # the breaker opened at once


async def test_pending_usage_is_retried_with_backoff_and_counted_once_on_recovery(world):
    world.usage.error = Unavailable("down")
    worker = world.worker()
    batches = [world.send_data({"message": f"m{i}"}, partition=i) for i in range(3)]
    assert await worker.run_once() == 3
    assert worker.usage_pending == 3
    calls_after_first_round = len(world.usage.calls)
    # Only the first failure is tried inline; the rest are queued without calling.
    assert calls_after_first_round < 3 + 1

    for _ in range(3):  # still backing off: the recorder is not hammered
        await worker.run_once()
    assert len(world.usage.calls) == calls_after_first_round

    world.usage.error = None
    world.clock.value += 3600
    assert await worker.run_once() == 0
    assert worker.usage_pending == 0
    assert {b for _, b in world.usage.seen} == set(batches)
    assert world.usage.totals()[0] == 3


async def test_usage_retry_backs_off_exponentially_while_down(world):
    world.usage.error = Unavailable("down")
    worker = world.worker()
    world.send("m")
    await worker.run_once()
    gaps = []
    for _ in range(5):
        before = len(world.usage.calls)
        steps = 0
        while len(world.usage.calls) == before:
            world.clock.value += 0.25
            await worker.run_once()
            steps += 1
        gaps.append(steps * 0.25)
    assert gaps[-1] > gaps[0] and gaps[-1] <= 30.0 + 0.25


async def test_a_hanging_usage_database_delays_a_round_by_at_most_the_timeout(world):
    world.usage.delay = 30
    world.send("a", partition=0)
    world.send("b", partition=1)
    worker = world.worker(usage_timeout_seconds=0.1)
    started = time.perf_counter()
    assert await worker.run_once() == 2
    assert time.perf_counter() - started < 3
    assert await world.stored() == ["a", "b"] and world.broker.dead == []
    assert worker.usage_pending >= 1
    # While it is down the next rounds do not wait for it at all.
    started = time.perf_counter()
    for _ in range(5):
        await worker.run_once()
    assert time.perf_counter() - started < 1.0


async def test_a_usage_failure_does_not_block_or_reorder_later_log_data(world):
    world.usage.error = Unavailable("down")
    for text in "abc":
        world.send(text)
    worker = world.worker()
    assert await worker.run_once() == 3
    world.send("d")
    assert await worker.run_once() == 1
    assert await world.stored() == ["a", "b", "c", "d"]


async def test_unexpected_usage_errors_are_contained(world):
    world.usage.error = RuntimeError("boom with password=hunter2")
    world.send("m")
    worker = world.worker()
    assert await worker.run_once() == 1
    assert await world.stored() == ["m"] and world.broker.dead == []
    assert worker.usage_pending == 1


async def test_a_rejected_batch_is_dropped_not_retried_forever(world):
    world.usage.error = ValueError("bad arguments")
    before = usage_metric("dropped_rejected")
    world.send("m")
    worker = world.worker()
    assert await worker.run_once() == 1
    assert worker.usage_pending == 0
    assert usage_metric("dropped_rejected") - before == 1
    assert len(world.usage.calls) == 1


async def test_the_pending_queue_is_bounded_and_drops_the_oldest(world):
    world.usage.error = Unavailable("down")
    worker = world.worker(usage_max_pending=3)
    before = usage_metric("dropped_overflow")
    batches = [world.send_data({"message": str(i)}, partition=i % 4) for i in range(8)]
    assert await worker.run_once() == 8
    assert worker.usage_pending == 3
    assert usage_metric("dropped_overflow") - before == 5
    world.usage.error = None
    world.clock.value += 3600
    await worker.run_once()
    counted = {b for _, b in world.usage.seen}
    assert len(counted) == 3 and counted <= set(batches)
    assert await world.stored() == sorted(str(i) for i in range(8))  # all log data is there


async def test_old_pending_usage_expires(world):
    world.usage.error = Unavailable("down")
    worker = world.worker(usage_max_age_seconds=100)
    world.send("m")
    await worker.run_once()
    assert worker.usage_pending == 1
    before = usage_metric("dropped_expired")
    world.usage.error = None
    world.clock.value += 101
    await worker.run_once()
    assert worker.usage_pending == 0 and world.usage.seen == {}
    assert usage_metric("dropped_expired") - before == 1


async def test_each_drain_is_bounded(world):
    world.usage.error = Unavailable("down")
    worker = world.worker(usage_drain_per_round=2, usage_max_pending=100)
    for i in range(7):
        world.send(str(i), partition=i % 4)
    await worker.run_once()
    await worker.run_once()
    assert worker.usage_pending == 7 or worker.usage_pending == 6
    world.usage.error = None
    world.clock.value += 3600
    world.usage.calls.clear()
    await worker.run_once()
    assert len(world.usage.calls) == 2  # at most usage_drain_per_round per round
    assert worker.usage_pending in (4, 5)


async def test_shutdown_drains_once_and_reports_what_it_could_not_count(world):
    world.usage.error = Unavailable("down")
    worker = world.worker()
    stop = asyncio.Event()
    world.send("m")
    before = usage_metric("dropped_shutdown")
    task = asyncio.create_task(worker.run_forever(stop))
    for _ in range(500):
        if worker.usage_pending:
            break
        await asyncio.sleep(0.01)
    stop.set()
    await asyncio.wait_for(task, 10)
    assert usage_metric("dropped_shutdown") - before == 1
    assert world.broker.released == ["w1"] and await world.stored() == ["m"]


async def test_shutdown_delivers_pending_usage_when_the_recorder_is_back(world):
    world.usage.error = Unavailable("down")
    worker = world.worker()
    world.send("m")
    await worker.run_once()
    assert worker.usage_pending == 1
    world.usage.error = None
    stop = asyncio.Event()
    stop.set()
    await worker.run_forever(stop)
    assert world.usage.totals()[0] == 1


async def test_concurrent_partitions_record_each_batch_once(world):
    batches = [world.send_data({"message": f"m{i}"}, partition=i % 4) for i in range(40)]
    worker = world.worker(max_messages=100)
    while await worker.run_once():
        pass
    assert sorted(b for _, b in world.usage.seen) == sorted(batches)
    assert len(world.usage.calls) == 40


# -- the real recorder -----------------------------------------------------------------------


@pytest.fixture
async def real(world, tmp_path):
    db = await open_database(tmp_path / "meta.db")
    await seed_project(db, world.tenant, world.project)
    world.usage = SqlUsageRecorder(db)
    yield db
    await db.close()


async def test_real_recorder_counts_and_survives_redelivery(world, real):
    data = [{"message": "a"}, {"message": "b"}]
    world.send_data(*data)
    original = world.broker.commit
    calls = {"n": 0}

    async def fail_once(*args):
        calls["n"] += 1
        if calls["n"] == 1:
            raise Unavailable("commit failed")
        await original(*args)

    world.broker.commit = fail_once
    worker = world.worker()
    assert await worker.run_once() == 0
    world.clock.value += 3600
    assert await worker.run_once() == 1
    assert await total(real, world.project) == (2, sum(compact(d) for d in data))
    assert await world.stored() == ["a", "b"]


async def test_real_recorder_database_locked_by_someone_else_never_blocks_log_data(
    world, real, tmp_path
):
    """A real outage: another connection holds the SQLite write lock."""
    world.send("m")
    blocker = sqlite3.connect(tmp_path / "meta.db", isolation_level=None, timeout=1)
    blocker.execute("BEGIN IMMEDIATE")
    try:
        worker = world.worker(usage_timeout_seconds=0.3)
        started = time.perf_counter()
        assert await worker.run_once() == 1
        elapsed = time.perf_counter() - started
        assert await world.stored() == ["m"] and world.broker.dead == []
        assert world.broker.position(0) == 1
        assert worker.usage_pending == 1
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    # SQLite cannot interrupt its busy wait, so cancellation by our timeout may wait for it.
    assert elapsed < 8, elapsed
    world.clock.value += 3600
    await worker.run_once()
    assert worker.usage_pending == 0
    assert await total(real, world.project) == (1, compact({"message": "m"}))


async def test_real_recorder_with_two_workers_and_duplicates_counts_exactly(world, real, tmp_path):
    second_db = await open_database(tmp_path / "meta.db")
    try:
        first = world.worker("w1", usage=SqlUsageRecorder(real))
        second = world.worker("w2", usage=SqlUsageRecorder(second_db))
        for i in range(12):
            key, value = encode(
                envelope(world.tenant, world.project, {"message": f"m{i}"}, batch_id=f"b{i}")
            )
            world.broker.append(i % 4, key, value)
            if i % 3 == 0:
                world.broker.append(i % 4, key, value)  # published twice
        for _ in range(10):
            await asyncio.gather(first.run_once(), second.run_once())
        assert await total(real, world.project) == (12, sum(compact({"message": f"m{i}"}) for i in range(12)))
    finally:
        await second_db.close()


# -- real broker and store: crash and redelivery -----------------------------------------------


async def test_real_broker_crash_after_usage_before_commit_redelivers_and_counts_once(
    tmp_path,
):
    broker = SqliteBroker(tmp_path / "broker.db", partitions=2, max_backlog=1000, lease_seconds=60)
    base = BaseWorld(tmp_path)
    db = await open_database(tmp_path / "meta.db")
    await seed_project(db, base.tenant, base.project)
    recorder = SqlUsageRecorder(db)
    key, value = encode(
        envelope(base.tenant, base.project, {"message": "x"}, {"message": "y"}, batch_id="bb")
    )
    await broker.publish(key, value)

    def make(name):
        return ProcessingWorker(
            broker=broker, store=base.store, mappings=base.mappings, directory=base.directory,
            consumer_id=name, usage=recorder, clock=lambda: NOW + timedelta(seconds=2),
            rng=random.Random(1),
        )

    class DyingBroker:
        """Delegates to the real broker but 'crashes' on commit."""

        def __init__(self, inner):
            self.inner = inner

        def __getattr__(self, name):
            return getattr(self.inner, name)

        async def commit(self, *args):
            raise Crash()

    try:
        dying = ProcessingWorker(
            broker=DyingBroker(broker), store=base.store, mappings=base.mappings,
            directory=base.directory, consumer_id="w1", usage=recorder,
            clock=lambda: NOW + timedelta(seconds=2),
        )
        with pytest.raises(Crash):
            await dying.run_once()
        assert await total(db, base.project) == (2, compact({"message": "x"}) + compact({"message": "y"}))
        assert await broker.lag(PROCESSING_GROUP) == 1
        await broker.release(PROCESSING_GROUP, "w1")  # what lease expiry does
        assert await make("w2").run_once() == 1
        assert await broker.lag(PROCESSING_GROUP) == 0
        assert (await total(db, base.project))[0] == 2  # not 4
        assert await base.stored() == ["x", "y"]
    finally:
        await broker.close()
        await db.close()
        await base.store.close()
