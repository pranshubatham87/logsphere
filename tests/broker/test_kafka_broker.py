"""KafkaBroker against in-process fakes. This does not prove behaviour on real Kafka."""

import asyncio
import os
import uuid
from types import SimpleNamespace

import pytest
from aiokafka import AIOKafkaConsumer, AIOKafkaProducer, TopicPartition
from aiokafka.admin import AIOKafkaAdminClient
from aiokafka.errors import CommitFailedError, KafkaConnectionError

from logsphere.broker.kafka import KafkaBroker
from logsphere.broker.limits import TenantBacklogFull
from logsphere.contracts.errors import BrokerUnavailable, StaleOwner
from logsphere.contracts.ports import Broker

GROUP = "processing"
TOPIC = "logs.ingest"


class Cluster:
    def __init__(self, partitions: int = 2) -> None:
        self.logs = {TOPIC: [[] for _ in range(partitions)], f"{TOPIC}.dlq": [[]]}
        self.committed: dict[tuple[str, TopicPartition], int] = {}
        self.fail_send: Exception | None = None
        self.hang_send = False
        self.fail_commit: Exception | None = None
        self.hang_commit = False
        self.consumers: list[FakeConsumer] = []
        self.producer_options: dict = {}
        self.commits: list[int] = []

    def factories(self):
        return {
            "producer_factory": lambda **kw: FakeProducer(self, kw),
            "consumer_factory": lambda **kw: FakeConsumer(self, kw),
            "admin_factory": lambda **kw: FakeAdmin(self),
        }


class FakeProducer:
    def __init__(self, cluster, options):
        self.cluster = cluster
        cluster.producer_options = options

    async def start(self):
        pass

    async def stop(self):
        pass

    async def partitions_for(self, topic):
        return set(range(len(self.cluster.logs[topic])))

    async def send(self, topic, value=None, key=None, headers=None):
        future = asyncio.get_running_loop().create_future()
        if self.cluster.fail_send:
            future.set_exception(self.cluster.fail_send)
        elif not self.cluster.hang_send:
            partition = sum(key) % len(self.cluster.logs[topic])
            log = self.cluster.logs[topic][partition]
            log.append(SimpleNamespace(offset=len(log), key=key, value=value, headers=headers))
            future.set_result(SimpleNamespace(partition=partition, offset=len(log) - 1))
        return future


class FakeConsumer:
    def __init__(self, cluster, options):
        self.cluster = cluster
        self.options = options
        self.group = options.get("group_id")
        self.listener = None
        self.positions: dict[TopicPartition, int] = {}
        self.paused: set[TopicPartition] = set()
        self.stopped = False

    def subscribe(self, topics, listener=None):
        self.listener = listener

    async def start(self):
        if self.group:
            self.cluster.consumers.append(self)
            self.assign([TopicPartition(TOPIC, p) for p in range(len(self.cluster.logs[TOPIC]))])

    def assign(self, tps):
        self.listener.on_partitions_revoked(list(self.positions))
        self.positions = {tp: self.cluster.committed.get((self.group, tp), 0) for tp in tps}
        self.paused = set()
        self.listener.on_partitions_assigned(tps)

    async def stop(self):
        self.stopped = True

    def pause(self, *tps):
        self.paused.update(tps)

    def resume(self, *tps):
        self.paused.difference_update(tps)

    def seek(self, tp, offset):
        self.positions[tp] = offset

    async def getmany(self, timeout_ms=0, max_records=None):
        result = {}
        left = max_records
        for tp, position in list(self.positions.items()):
            if tp in self.paused or left <= 0:
                continue
            records = self.cluster.logs[TOPIC][tp.partition][position : position + left]
            if records:
                result[tp] = records
                self.positions[tp] += len(records)
                left -= len(records)
        if not result and timeout_ms:
            await asyncio.sleep(timeout_ms / 1000)
        return result

    async def commit(self, offsets):
        if self.cluster.hang_commit:
            await asyncio.sleep(3_600)
        if self.cluster.fail_commit:
            raise self.cluster.fail_commit
        for tp, offset in offsets.items():
            self.cluster.committed[(self.group, tp)] = offset
            self.cluster.commits.append(offset)

    async def beginning_offsets(self, tps):
        return dict.fromkeys(tps, 0)

    async def end_offsets(self, tps):
        return {tp: len(self.cluster.logs[TOPIC][tp.partition]) for tp in tps}


class FakeAdmin:
    def __init__(self, cluster):
        self.cluster = cluster

    async def start(self):
        pass

    async def close(self):
        pass

    async def list_consumer_group_offsets(self, group, partitions=None):
        return {
            tp: SimpleNamespace(offset=self.cluster.committed.get((group, tp), -1))
            for tp in partitions
        }


async def test_incomplete_offset_answer_is_unavailable_not_full_backlog():
    """Found on real Kafka: right after a broker restart aiokafka returned {} while the
    coordinator was loading offsets, which read as 'nothing committed' (lag = whole topic)."""
    cluster = Cluster()
    broker = make(cluster)
    await broker.publish("t:p", b"v")

    async def loading(group, partitions=None):
        return {}

    broker._admin = SimpleNamespace(list_consumer_group_offsets=loading, close=lambda: None)
    with pytest.raises(BrokerUnavailable):
        await broker.lag(GROUP)
    broker._admin = None
    await broker.close()


def make(cluster, **options) -> KafkaBroker:
    return KafkaBroker("unused:9092", **cluster.factories(), **options)


async def take(broker, limit=100):
    return await broker.consume(GROUP, "c1", max_messages=limit, wait_seconds=0)


async def test_publish_requires_all_acks_and_idempotence():
    cluster = Cluster()
    broker = make(cluster, max_message_bytes=1_000)
    assert isinstance(broker, Broker)
    ack = await broker.publish("k", b"v")
    assert (ack.partition, ack.offset) == (sum(b"k") % 2, 0)
    options = cluster.producer_options
    assert options["acks"] == "all" and options["enable_idempotence"] is True
    assert options["max_request_size"] > 1_000
    with pytest.raises(BrokerUnavailable):
        await broker.publish("k", b"x" * 1_001)
    await broker.close()


async def test_real_clients_accept_the_adapter_options():
    """Catches misspelled option names without a server."""
    built = []

    def capture(real):
        def factory(**options):
            built.append(real(**options))
            raise KafkaConnectionError()

        return factory

    broker = KafkaBroker(
        "localhost:1",
        producer_factory=capture(AIOKafkaProducer),
        consumer_factory=capture(AIOKafkaConsumer),
        admin_factory=capture(AIOKafkaAdminClient),
    )
    with pytest.raises(BrokerUnavailable):
        await broker.publish("k", b"v")
    with pytest.raises(BrokerUnavailable):
        await take(broker)
    with pytest.raises(KafkaConnectionError):
        await broker._get_probe()
    with pytest.raises(KafkaConnectionError):
        await broker._get_admin()
    assert [type(c) for c in built] == [
        AIOKafkaProducer,
        AIOKafkaConsumer,
        AIOKafkaConsumer,
        AIOKafkaAdminClient,
    ]
    for client in built[:3]:
        await client.stop()
    await built[3].close()


@pytest.mark.parametrize("failure", ["error", "hang"])
async def test_publish_failure_or_timeout_is_never_success(failure):
    cluster = Cluster()
    if failure == "error":
        cluster.fail_send = KafkaConnectionError()
    else:
        cluster.hang_send = True
    broker = make(cluster, timeout_seconds=0.1)
    with pytest.raises(BrokerUnavailable):
        await broker.publish("k", b"v")
    await broker.close()


async def test_redelivers_until_committed_and_never_moves_back():
    cluster = Cluster(partitions=1)
    broker = make(cluster)
    for i in range(5):
        await broker.publish("k", str(i).encode())
    first = await take(broker)
    again = await take(broker)
    assert [m.offset for m in first] == [m.offset for m in again] == [0, 1, 2, 3, 4]
    assert {m.delivery_count for m in again} == {2}
    await broker.commit(GROUP, "c1", again[2])
    await broker.commit(GROUP, "c1", again[0])
    assert cluster.commits == [3]
    assert [m.offset for m in await take(broker)] == [3, 4]
    assert await broker.lag(GROUP) == 2
    await broker.close()


async def test_buffer_is_bounded_and_order_kept_across_fetches():
    cluster = Cluster(partitions=1)
    broker = make(cluster)
    for i in range(30):
        await broker.publish("k", str(i).encode())
    for _ in range(5):
        batch = await take(broker, limit=4)
        assert [m.offset for m in batch] == [0, 1, 2, 3]
    session = broker._sessions[(GROUP, "c1")]
    assert sum(len(s.pending) for s in session.partitions.values()) <= 4
    seen = []
    while batch := await take(broker, limit=4):
        seen += [m.offset for m in batch]
        await broker.commit(GROUP, "c1", batch[-1])
    assert seen == list(range(30))
    await broker.close()


async def test_rebalance_makes_old_messages_stale():
    cluster = Cluster(partitions=2)
    broker = make(cluster)
    await broker.publish("a", b"1")
    await broker.publish("b", b"2")
    old = await take(broker)
    consumer = cluster.consumers[0]
    consumer.assign([TopicPartition(TOPIC, 0)])
    for message in old:
        with pytest.raises(StaleOwner):
            await broker.commit(GROUP, "c1", message)
        with pytest.raises(StaleOwner):
            await broker.dead_letter(GROUP, "c1", message, "late")
    assert cluster.commits == [] and cluster.logs[f"{TOPIC}.dlq"][0] == []
    new = await take(broker)
    assert [m.partition for m in new] == [0]
    await broker.commit(GROUP, "c1", new[0])
    await broker.close()


async def test_commit_rejected_by_the_group_is_stale_owner():
    cluster = Cluster(partitions=1)
    broker = make(cluster)
    await broker.publish("k", b"v")
    message = (await take(broker))[0]
    cluster.fail_commit = CommitFailedError()
    with pytest.raises(StaleOwner):
        await broker.commit(GROUP, "c1", message)
    await broker.close()


@pytest.mark.parametrize("failure", ["error", "hang"])
async def test_commit_outage_is_unavailable_and_message_remains(failure):
    cluster = Cluster(partitions=1)
    broker = make(cluster, timeout_seconds=0.1)
    await broker.publish("k", b"v")
    message = (await take(broker))[0]
    if failure == "error":
        cluster.fail_commit = KafkaConnectionError()
    else:
        cluster.hang_commit = True
    with pytest.raises(BrokerUnavailable):
        await broker.commit(GROUP, "c1", message)
    assert [m.offset for m in await take(broker)] == [0]
    cluster.fail_commit, cluster.hang_commit = None, False
    await broker.commit(GROUP, "c1", message)
    assert await take(broker) == []
    await broker.close()


async def test_dead_letter_writes_dlq_then_commits():
    cluster = Cluster(partitions=1)
    broker = make(cluster)
    await broker.publish("k", b"poison")
    message = (await take(broker))[0]
    cluster.fail_send = KafkaConnectionError()
    with pytest.raises(BrokerUnavailable):
        await broker.dead_letter(GROUP, "c1", message, "bad")
    assert cluster.commits == []  # not committed unless quarantined
    cluster.fail_send = None
    await broker.dead_letter(GROUP, "c1", message, "bad")
    record = cluster.logs[f"{TOPIC}.dlq"][0][0]
    assert record.value == b"poison"
    assert dict(record.headers)["logsphere-reason"] == b"bad"
    assert dict(record.headers)["logsphere-offset"] == b"0"
    assert cluster.commits == [1]
    await broker.close()


async def test_backlog_limit_and_release():
    cluster = Cluster(partitions=1)
    broker = make(cluster, max_backlog=2, backlog_refresh_seconds=0)
    await broker.publish("k", b"1")
    await broker.publish("k", b"2")
    with pytest.raises(BrokerUnavailable, match="backlog"):
        await broker.publish("k", b"3")
    messages = await take(broker)
    await broker.commit(GROUP, "c1", messages[-1])
    await broker.publish("k", b"3")
    consumer = cluster.consumers[0]
    assert consumer.options["enable_auto_commit"] is False
    assert consumer.options["request_timeout_ms"] > consumer.options["session_timeout_ms"]
    await broker.release(GROUP, "c1")
    assert consumer.stopped
    with pytest.raises(StaleOwner):
        await broker.commit(GROUP, "c1", messages[-1])
    await broker.close()
    with pytest.raises(BrokerUnavailable):
        await broker.publish("k", b"4")


async def test_tenant_share_is_counted_per_process_and_freed_by_commits():
    cluster = Cluster(partitions=1)
    broker = make(cluster, max_backlog=10, max_tenant_share=0.3, backlog_refresh_seconds=0)
    results = await asyncio.gather(
        *(broker.publish("noisy:p", b"v") for _ in range(8)), return_exceptions=True
    )
    assert sum(isinstance(r, TenantBacklogFull) for r in results) == 5
    await broker.publish("quiet:p", b"v")
    messages = await take(broker)
    await broker.commit(GROUP, "c1", messages[1])
    await broker.publish("noisy:p", b"v")
    await broker.publish("noisy:p", b"v")
    with pytest.raises(TenantBacklogFull):
        await broker.publish("noisy:p", b"v")
    await broker.close()


async def test_failed_sends_do_not_use_up_the_tenant_share():
    cluster = Cluster(partitions=1)
    broker = make(cluster, max_backlog=4, max_tenant_share=0.5, backlog_refresh_seconds=0)
    cluster.fail_send = KafkaConnectionError()
    for _ in range(5):
        with pytest.raises(BrokerUnavailable):
            await broker.publish("t:p", b"v")
    cluster.fail_send = None
    await broker.publish("t:p", b"v")
    await broker.publish("t:p", b"v")
    assert broker._tenants.counts == {"t": 2}
    await broker.close()


async def test_tenant_share_is_not_enforced_while_lag_is_unknown():
    cluster = Cluster(partitions=1)
    broker = make(cluster, max_backlog=10, max_tenant_share=0.1, backlog_refresh_seconds=0)
    await broker.publish("t:p", b"v")

    async def unreadable(group):
        raise BrokerUnavailable("down")

    broker._positions = unreadable
    for _ in range(3):
        await broker.publish("t:p", b"v")
    assert not broker._tenants.counts
    await broker.close()


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("LOGSPHERE_TEST_KAFKA_URL"), reason="LOGSPHERE_TEST_KAFKA_URL is not set"
)
async def test_real_kafka_round_trip():
    """Needs the topic named below and its .dlq to be creatable or already present."""
    topic = os.environ.get("LOGSPHERE_TEST_KAFKA_TOPIC", "logsphere.test")
    broker = KafkaBroker(os.environ["LOGSPHERE_TEST_KAFKA_URL"], topic=topic)
    group = f"test-{uuid.uuid4().hex}"
    marker = uuid.uuid4().hex.encode()
    try:
        await broker.ping()
        await broker.publish("k", marker)
        async with asyncio.timeout(45):
            found = None
            while found is None:
                batch = await broker.consume(group, "c1", max_messages=100, wait_seconds=1)
                found = next((m for m in batch if m.value == marker), None)
                for message in batch:
                    if found is None:
                        await broker.commit(group, "c1", message)
        await broker.dead_letter(group, "c1", found, "integration")
        assert await broker.lag(group) >= 0
    finally:
        await broker.close()
