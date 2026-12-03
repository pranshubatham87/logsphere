import asyncio
import io
import json
import logging
import random
import time
from datetime import timedelta
from uuid import uuid4

import pytest
import structlog
from prometheus_client import REGISTRY

from logsphere.broker.sqlite import SqliteBroker, partition_for
from logsphere.common.logging import configure_logging
from logsphere.contracts.errors import PermanentStorageError, StorageUnavailable, Unavailable
from logsphere.contracts.models import FieldMapping, ProjectStatus
from logsphere.contracts.ports import Broker
from logsphere.contracts.query import LogQuery
from logsphere.processing.worker import ProcessingWorker
from logsphere.storage.sqlite import SqliteLogStore
from tests.processing.fakes import (
    NOW,
    FakeBroker,
    FakeDirectory,
    FakeMappings,
    encode,
    envelope,
)

CANARY = "canary-s3cret-value"


class Clock:
    def __init__(self) -> None:
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value


class FlakyStore(SqliteLogStore):
    """A real store with switchable failures and a record of write order."""

    def __init__(self, path) -> None:
        super().__init__(path, clock=lambda: NOW)
        self.error: Exception | None = None
        self.reject_message: str | None = None
        self.hang_tenant = None
        self.writes: list[list[str]] = []

    async def write_batch(self, events):
        if self.error:
            raise self.error
        if self.hang_tenant and any(e.tenant_id == self.hang_tenant for e in events):
            await asyncio.sleep(60)
        if self.reject_message and any(e.message == self.reject_message for e in events):
            raise PermanentStorageError("rejected")
        count = await super().write_batch(events)
        self.writes.append([e.message for e in events])
        return count


class World:
    def __init__(self, tmp_path, partitions=4) -> None:
        self.broker = FakeBroker(partitions)
        self.directory = FakeDirectory()
        self.mappings = FakeMappings()
        self.store = FlakyStore(tmp_path / "logs.db")
        self.clock = Clock()
        self.tenant, self.project = uuid4(), uuid4()
        self.directory.add(self.tenant, self.project)

    def worker(self, name="w1", **options) -> ProcessingWorker:
        options.setdefault("clock", lambda: NOW + timedelta(seconds=2))
        options.setdefault("monotonic", self.clock)
        options.setdefault("rng", random.Random(7))
        options.setdefault("max_attempts", 3)
        return ProcessingWorker(
            broker=self.broker, store=self.store, mappings=self.mappings,
            directory=self.directory, consumer_id=name, **options,
        )

    def send(self, *messages, partition=0, scope=None, **changes) -> int:
        tenant, project = scope or (self.tenant, self.project)
        key, value = encode(envelope(tenant, project, *[{"message": m} for m in messages], **changes))
        return self.broker.append(partition, key, value)

    def other_project(self, status=ProjectStatus.ACTIVE):
        scope = (uuid4(), uuid4())
        self.directory.add(*scope, status)
        return scope

    async def stored(self, scope=None) -> list[str]:
        tenant, project = scope or (self.tenant, self.project)
        page = await self.store.search(
            LogQuery(
                tenant_id=tenant, project_id=project, start=NOW - timedelta(1),
                end=NOW + timedelta(1), limit=1000,
            )
        )
        return sorted(event.message for event in page.events)

    async def rounds(self, worker, count, advance=3600.0) -> int:
        total = 0
        for _ in range(count):
            total += await worker.run_once()
            self.clock.value += advance
        return total


@pytest.fixture
async def world(tmp_path):
    instance = World(tmp_path)
    yield instance
    await instance.store.close()


def metric(name, **labels) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


async def test_stores_then_commits_in_partition_order(world):
    assert isinstance(world.broker, Broker)
    world.send("a1", "a2", partition=0)
    world.send("a3", partition=0)
    world.send("b1", partition=1)
    stored_before = metric("logsphere_processing_events_total", outcome="stored")
    order: list[str] = []
    original = world.broker.commit

    async def commit(group, consumer, message):
        order.append(f"commit-{message.partition}")
        # Everything up to this offset is durable at the moment of commit.
        visible = await world.stored()
        expected = {0: ["a1", "a2", "a3"], 1: ["b1"]}[message.partition]
        assert set(expected) <= set(visible)
        await original(group, consumer, message)

    world.broker.commit = commit
    assert await world.worker().run_once() == 3
    assert await world.stored() == ["a1", "a2", "a3", "b1"]
    assert (world.broker.position(0), world.broker.position(1)) == (2, 1)
    assert ["a1", "a2", "a3"] in world.store.writes  # one batch insert, in order
    assert sorted(order) == ["commit-0", "commit-1"]
    assert metric("logsphere_processing_events_total", outcome="stored") - stored_before == 4
    assert await world.worker().run_once() == 0


@pytest.mark.parametrize("dependency", ["store", "directory", "mapping", "unexpected"])
async def test_outage_never_commits_or_dead_letters(world, dependency):
    world.mappings.add(world.tenant, world.project, FieldMapping(version=1))
    world.send("a", mapping_version=1)
    world.send("b", mapping_version=1)
    error = StorageUnavailable("down") if dependency == "store" else Unavailable("down")
    target = {
        "store": world.store, "directory": world.directory, "mapping": world.mappings,
        "unexpected": world.store,
    }[dependency]
    target.error = RuntimeError("bug") if dependency == "unexpected" else error
    worker = world.worker(max_attempts=2)
    assert await world.rounds(worker, 50) == 0
    assert world.broker.position(0) == 0 and world.broker.dead == []
    assert world.broker.commits == []
    target.error = None
    assert await world.rounds(worker, 1) == 2
    assert await world.stored() == ["a", "b"]
    assert world.broker.position(0) == 2


async def test_backoff_grows_with_jitter_is_capped_and_resets(world):
    world.send("a")
    world.store.error = StorageUnavailable("down")
    worker = world.worker(backoff_base_seconds=1.0, backoff_max_seconds=8.0)
    delays = []
    for _ in range(8):
        await worker.run_once()
        state = worker._partitions[0]
        delays.append(state.retry_at - world.clock.value)
        # Nothing is attempted before the delay has passed.
        failures = state.failures
        world.clock.value = state.retry_at - 0.001
        await worker.run_once()
        assert worker._partitions[0].failures == failures
        world.clock.value = state.retry_at
    for index, delay in enumerate(delays):
        ceiling = min(8.0, 2.0**index)
        assert ceiling / 2 <= delay <= ceiling
    assert len({round(d, 6) for d in delays[3:]}) > 1  # jitter at the cap
    world.store.error = None
    assert await worker.run_once() == 1
    assert worker._partitions[0].failures == 0


async def test_sdk_shaped_event_is_searchable_by_its_attributes(world):
    data = {"level": "FATAL", "message": "boom", "attributes": {"order_id": "ORD-101"}}
    world.broker.append(0, *encode(envelope(world.tenant, world.project, data)))
    assert await world.worker().run_once() == 1
    query = LogQuery(
        tenant_id=world.tenant, project_id=world.project, start=NOW - timedelta(1),
        end=NOW + timedelta(1),
        filters=({"field": "attributes.order_id", "operator": "equals", "value": "ORD-101"},),
    )
    (event,) = (await world.store.search(query)).events
    assert event.level == "FATAL" and event.timestamp.utcoffset() == timedelta(0)


async def test_crash_between_write_and_commit_leaves_no_duplicates(world):
    world.send("a", "b")
    world.send("c")

    class Crash(BaseException):
        pass

    original = world.broker.commit

    async def die(*_):
        raise Crash

    world.broker.commit = die
    with pytest.raises(Crash):
        await world.worker("dead").run_once()
    assert await world.stored() == ["a", "b", "c"]
    assert world.broker.position(0) == 0
    world.broker.commit = original
    await world.broker.release("processing", "dead")  # the lease expires

    duplicates = metric("logsphere_processing_events_total", outcome="duplicate")
    later = world.worker("replacement", clock=lambda: NOW + timedelta(hours=1))
    assert await later.run_once() == 2
    assert await world.stored() == ["a", "b", "c"]
    assert world.broker.position(0) == 2
    assert metric("logsphere_processing_events_total", outcome="duplicate") - duplicates == 3


async def test_commit_failure_retries_without_duplicates(world):
    world.send("a")
    world.broker.failing.add("commit")
    worker = world.worker()
    assert await worker.run_once() == 0
    world.broker.failing.clear()
    world.clock.value += 3600
    assert await worker.run_once() == 1
    assert await world.stored() == ["a"]


async def test_stale_owner_is_dropped_and_the_new_owner_finishes(world):
    world.send("a")
    original = world.store.write_batch

    async def write_then_lose_ownership(events):
        count = await original(events)
        world.broker.steal("processing", 0, "w2")
        return count

    world.store.write_batch = write_then_lose_ownership
    stale = metric("logsphere_processing_messages_total", outcome="stale_owner")
    first = world.worker("w1")
    assert await first.run_once() == 0
    assert world.broker.position(0) == 0 and first._partitions == {}
    assert metric("logsphere_processing_messages_total", outcome="stale_owner") == stale + 1
    world.store.write_batch = original
    assert await world.worker("w2").run_once() == 1
    assert await first.run_once() == 0
    assert await world.stored() == ["a"]


async def test_stale_owner_during_dead_letter(world):
    world.broker.append(0, "k", b"not json")
    original = world.broker.dead_letter

    async def stolen(group, consumer, message, reason):
        world.broker.steal(group, 0, "other")
        await original(group, consumer, message, reason)

    world.broker.dead_letter = stolen
    assert await world.worker(max_attempts=1).run_once() == 0
    assert world.broker.dead == [] and world.broker.position(0) == 0


def poison(kind, world) -> tuple[str, bytes]:
    item = envelope(world.tenant, world.project, {"message": f"password={CANARY}"})
    key, value = encode(item)
    document = json.loads(value)
    if kind == "not_json":
        return key, b"{" + CANARY.encode()
    if kind == "not_utf8":
        return key, b"\xff\xfe\x00"
    if kind == "deeply_nested":
        return key, value.replace(b'"data": {', b'"data": {"x": ' + b"[" * 100_000, 1)
    if kind == "missing_field":
        del document["tenant_id"]
        return key, json.dumps(document).encode()
    if kind == "schema":
        document["schema_version"] = 99
        return key, json.dumps(document).encode()
    if kind == "key":
        return f"{uuid4()}:{world.project}", value
    if kind == "mapping":
        document["mapping_version"] = 42
        return key, json.dumps(document).encode()
    raise AssertionError(kind)


@pytest.mark.parametrize(
    ("kind", "reason"),
    [
        ("not_json", "invalid_envelope"), ("not_utf8", "invalid_envelope"),
        ("deeply_nested", "invalid_envelope"), ("missing_field", "invalid_envelope"),
        ("schema", "unsupported_schema_version"), ("key", "key_mismatch"),
    ],
)
async def test_poison_is_dead_lettered_after_bounded_attempts_in_order(world, kind, reason):
    world.send("before")
    world.broker.append(0, *poison(kind, world))
    world.send("after")
    worker = world.worker(max_attempts=3)
    assert await worker.run_once() == 1  # "before" is committed; the poison waits
    assert world.broker.position(0) == 1 and world.broker.dead == []
    assert await world.stored() == ["before"]  # nothing after the failure is stored
    world.clock.value += 3600
    assert await worker.run_once() == 0
    assert world.broker.dead == []
    world.clock.value += 3600
    assert await worker.run_once() == 2
    assert [(p, o, r) for p, o, _, r in world.broker.dead] == [(0, 1, reason)]
    assert await world.stored() == ["after", "before"]
    assert world.broker.position(0) == 3
    assert CANARY not in world.broker.dead[0][3]


async def test_storage_rejection_isolates_the_bad_message(world):
    for text in ("a", "bad", "c"):
        world.send(text)
    world.store.reject_message = "bad"
    worker = world.worker(max_attempts=2)
    await world.rounds(worker, 3)
    assert [(o, r) for _, o, _, r in world.broker.dead] == [(1, "storage_rejected")]
    assert await world.stored() == ["a", "c"]
    assert world.broker.position(0) == 3


async def test_dead_letter_outage_keeps_the_message(world):
    world.broker.append(0, "k", b"junk")
    world.send("after")
    world.broker.failing.add("dead_letter")
    worker = world.worker(max_attempts=1)
    assert await world.rounds(worker, 5) == 0
    assert world.broker.position(0) == 0 and await world.stored() == []
    world.broker.failing.clear()
    await world.rounds(worker, 1)
    assert len(world.broker.dead) == 1 and await world.stored() == ["after"]


async def test_outage_after_good_messages_commits_only_those(world):
    broken = world.other_project()
    world.send("good")
    world.send("blocked", scope=broken, mapping_version=1)
    world.send("later")
    world.mappings.error = Unavailable("down")
    worker = world.worker()
    assert await worker.run_once() == 1
    assert world.broker.position(0) == 1 and await world.stored() == ["good"]


@pytest.mark.parametrize("failure", ["poison", "outage", "hang"])
async def test_one_bad_partition_does_not_block_others(world, failure):
    sick = world.other_project()
    if failure == "poison":
        world.broker.append(0, "k", b"junk")
    else:
        world.send("sick", scope=sick, partition=0, mapping_version=1)
        if failure == "outage":
            world.mappings.error = Unavailable("down")
        else:
            world.mappings.add(*sick, FieldMapping(version=1))
            world.store.hang_tenant = sick[0]
    worker = world.worker(max_attempts=1000, call_timeout_seconds=0.2)
    for index in range(5):
        world.send(f"ok{index}", partition=1)
        assert await worker.run_once() == 1
        world.clock.value += 3600
    assert await world.stored() == [f"ok{i}" for i in range(5)]
    assert world.broker.position(0) == 0 and world.broker.dead == []


async def test_inactive_projects_are_dropped_and_counted(world):
    deleting = world.other_project(ProjectStatus.PENDING_DELETION)
    deleted = world.other_project(ProjectStatus.DELETED)
    for scope in (deleting, deleted):
        world.send("x", "y", scope=scope)
    world.send("kept")
    dropped = metric("logsphere_processing_events_total", outcome="dropped_inactive_project")
    assert await world.worker().run_once() == 3
    after = metric("logsphere_processing_events_total", outcome="dropped_inactive_project")
    assert after - dropped == 4
    for scope in (deleting, deleted):
        assert await world.stored(scope) == []
    assert await world.stored() == ["kept"] and world.broker.position(0) == 3


async def test_unknown_project_is_retried_and_never_discarded(world):
    unknown = (uuid4(), uuid4())
    world.send("before")
    world.send("orphan", scope=unknown)
    world.send("after")

    def seen() -> float:
        return metric(
            "logsphere_processing_failures_total", stage="directory", kind="unknown_project"
        )

    earlier = seen()
    worker = world.worker(max_attempts=1)
    assert await world.rounds(worker, 30) == 1  # only what came before it
    assert world.broker.position(0) == 1 and world.broker.dead == []
    assert await world.stored() == ["before"]
    assert seen() > earlier
    world.directory.add(*unknown)  # e.g. the worker now reads the right database
    assert await world.rounds(worker, 1) == 2
    assert await world.stored(unknown) == ["orphan"]
    assert await world.stored() == ["after", "before"]


@pytest.mark.parametrize(
    ("change", "committed"), [("deleting", True), ("unknown", False), ("outage", False)]
)
async def test_project_is_checked_again_right_before_the_write(world, change, committed):
    world.send("a")
    world.send("b")
    original = world.directory.get_project_state
    calls = 0

    async def changes_after_preparation(*scope):
        nonlocal calls
        calls += 1
        if calls > 1:  # the first call is made while preparing
            if change == "outage":
                raise Unavailable("down")
            if change == "unknown":
                return None
            world.directory.add(*scope, ProjectStatus.PENDING_DELETION)
        return await original(*scope)

    world.directory.get_project_state = changes_after_preparation
    assert await world.worker().run_once() == (2 if committed else 0)
    assert world.store.writes == [] and await world.stored() == []
    assert world.broker.position(0) == (2 if committed else 0)
    assert world.broker.dead == [] and calls == 2  # one lookup per phase, not per message


@pytest.mark.parametrize(
    ("options", "largest", "expected"),
    [
        ({}, None, 8),  # unknown broker: assume the largest message the worker accepts
        ({}, 1_000_000, 100),
        ({}, 9_000_000, 14),
        ({"max_fetch_bytes": 10}, 1_000_000, 1),
        ({"max_messages": 3}, 1_000, 3),
    ],
)
async def test_fetch_size_is_bounded_by_bytes(world, options, largest, expected):
    if largest:
        world.broker.max_message_bytes = largest
    requested = []
    original = world.broker.consume

    async def counting(*args, max_messages, **kwargs):
        requested.append(max_messages)
        return await original(*args, max_messages=max_messages, **kwargs)

    world.broker.consume = counting
    await world.worker(**options).run_once()
    assert requested == [expected]


@pytest.mark.parametrize("partitions", [2, 20])
async def test_blocked_backlog_stays_small_owned_and_does_not_starve(world, tmp_path, partitions):
    """With the real SQLite broker: an unknown project holds a large backlog."""
    broker = SqliteBroker(
        tmp_path / "broker.db", partitions=partitions, max_backlog=10_000, lease_seconds=30,
        max_message_bytes=1_000_000, clock=world.clock,
    )
    world.broker = broker
    healthy = (world.tenant, world.project)

    def partition(scope) -> int:
        return partition_for(f"{scope[0]}:{scope[1]}", partitions)

    stuck = (uuid4(), uuid4())
    while partition(stuck) == partition(healthy):
        stuck = (uuid4(), uuid4())
    fetched = []
    original = broker.consume

    async def counting(*args, **kwargs):
        messages = await original(*args, **kwargs)
        fetched.append(len(messages))
        return messages

    broker.consume = counting
    try:
        for index in range(300):
            await broker.publish(*encode(envelope(*stuck, {"message": f"s{index}"})))
        worker = world.worker(backoff_base_seconds=10_000, backoff_max_seconds=10_000)
        await worker.run_once()
        for _ in range(20):
            world.clock.value += 5  # in total far longer than the lease
            await worker.run_once()
        assert fetched[0] <= 100 and max(fetched[1:]) <= 8, fetched
        # Ownership stayed alive: nobody else is given the blocked partition.
        rival = await original("processing", "rival", max_messages=500, wait_seconds=0)
        assert not [m for m in rival if m.partition == partition(stuck)]
        await broker.release("processing", "rival")
        for index in range(30):
            await broker.publish(*encode(envelope(*healthy, {"message": f"h{index:02d}"})))
        for _ in range(3 * partitions + 10):
            world.clock.value += 1
            await worker.run_once()
        assert await world.stored() == [f"h{i:02d}" for i in range(30)]
        assert await broker.lag("processing") == 300
        assert max(fetched[1:]) <= 100
    finally:
        await broker.close()


async def test_mapping_version_of_each_envelope_is_used_and_cached(world):
    for version, path in ((1, "a"), (2, "b")):
        world.mappings.add(
            world.tenant, world.project, FieldMapping(version=version, fields={"message": path})
        )
    for version in (1, 2, 1, 2):
        item = envelope(
            world.tenant, world.project, {"a": f"A{version}", "b": f"B{version}"},
            mapping_version=version,
        )
        world.broker.append(0, *encode(item))
    assert await world.worker().run_once() == 4
    assert set(await world.stored()) == {"A1", "B2"}
    assert world.mappings.calls == 2


async def test_consume_outage_backs_off(world):
    world.send("a")
    world.broker.failing.add("consume")
    worker = world.worker()
    assert await worker.run_once() == 0
    world.broker.failing.clear()
    assert await worker.run_once() == 0  # still backing off
    world.clock.value += 60
    assert await worker.run_once() == 1


async def test_batches_are_bounded(world):
    for index in range(10):
        world.send(f"m{index}a", f"m{index}b")
    assert await world.worker(max_batch_events=4, max_messages=7).run_once() == 7
    assert [len(batch) for batch in world.store.writes] == [4, 4, 4, 2]


async def test_concurrent_workers_share_the_work_without_duplicates(world):
    for index in range(40):
        world.send(f"m{index:02d}", partition=index % 4)
    first, second = world.worker("w1", max_messages=3), world.worker("w2", max_messages=3)
    for _ in range(30):
        await asyncio.gather(first.run_once(), second.run_once())
        # Ownership moves around while both are busy.
        await world.broker.release("processing", random.choice(["w1", "w2"]))
    await world.rounds(first, 40)
    assert await world.stored() == [f"m{i:02d}" for i in range(40)]
    assert await world.broker.lag("processing") == 0


async def test_run_forever_processes_stops_promptly_and_releases(world):
    worker = world.worker(monotonic=time.monotonic, poll_seconds=0.05, lag_interval_seconds=0)
    world.send("backlog", partition=3, scope=world.other_project())
    world.broker.steal("processing", 3, "someone-else")  # stays as lag
    stop = asyncio.Event()
    task = asyncio.create_task(worker.run_forever(stop))
    world.send("a")
    world.send("b", partition=2)
    async with asyncio.timeout(10):
        while await world.broker.lag("processing") != 1:
            await asyncio.sleep(0.01)
        while metric("logsphere_processing_lag_messages") != 1:
            await asyncio.sleep(0.01)
    stop.set()
    async with asyncio.timeout(2):
        await task
    assert world.broker.released == ["w1"]
    assert list(world.broker.owners.values()) == ["someone-else"]
    assert await world.stored() == ["a", "b"]


async def test_stop_during_an_outage_does_not_wait_for_backoff(world):
    world.send("a")
    world.store.error = StorageUnavailable("down")
    worker = world.worker(
        monotonic=time.monotonic, backoff_base_seconds=60, backoff_max_seconds=60
    )
    stop = asyncio.Event()
    task = asyncio.create_task(worker.run_forever(stop))
    async with asyncio.timeout(5):
        while not worker._partitions:
            await asyncio.sleep(0.01)
    stop.set()
    async with asyncio.timeout(2):
        await task
    assert world.broker.position(0) == 0 and world.broker.released == ["w1"]


async def test_stop_finishes_the_message_in_hand_and_takes_no_more(world):
    for text in ("a", "b", "c"):
        world.send(text)
    worker = world.worker()
    stop = asyncio.Event()
    original = world.directory.get_project_state

    async def stop_while_working(*scope):
        stop.set()
        return await original(*scope)

    world.directory.get_project_state = stop_while_working
    async with asyncio.timeout(5):
        await worker.run_forever(stop)
    assert await world.stored() == ["a"] and world.broker.position(0) == 1
    assert world.broker.owners == {}


async def test_cancellation_releases_ownership(world):
    sick = world.other_project()
    world.send("hang", scope=sick)
    world.store.hang_tenant = sick[0]
    worker = world.worker()
    task = asyncio.create_task(worker.run_forever(asyncio.Event()))
    async with asyncio.timeout(5):
        while not world.broker.owners:
            await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert world.broker.owners == {} and world.broker.position(0) == 0


async def test_logs_and_dead_letter_reasons_carry_no_customer_data(world):
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    stream = io.StringIO()
    configure_logging("processing-test", stream=stream)
    try:
        world.send(CANARY)
        world.store.error = RuntimeError(f"insert failed for row {CANARY}")
        worker = world.worker(max_attempts=1)
        await worker.run_once()
        world.store.error = None
        world.broker.append(1, "k", CANARY.encode())
        await world.rounds(worker, 2)
    finally:
        root.handlers, root.level = saved_handlers, saved_level
        structlog.reset_defaults()
    output = stream.getvalue()
    assert "processing_retry_scheduled" in output
    assert "processing_message_dead_lettered" in output
    assert CANARY not in output
    assert [reason for *_, reason in world.broker.dead] == ["invalid_envelope"]


def test_constructor_rejects_unbounded_settings(tmp_path):
    for options in ({"max_messages": 0}, {"max_attempts": 0}, {"backoff_base_seconds": 0}):
        with pytest.raises(ValueError):
            World(tmp_path).worker(**options)
