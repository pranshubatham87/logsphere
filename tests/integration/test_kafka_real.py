"""KafkaBroker against a real Kafka-compatible broker.

Skipped unless LOGSPHERE_TEST_KAFKA_URL is set (host:port). Each test creates its own
uniquely named topics (3 partitions, plus a DLQ) through the admin API and deletes them.
"""

import asyncio
import os
import uuid

import pytest
from aiokafka import AIOKafkaConsumer
from aiokafka.admin import AIOKafkaAdminClient, NewTopic

from logsphere.broker.kafka import KafkaBroker
from logsphere.contracts.errors import BrokerUnavailable, StaleOwner
from logsphere.contracts.ports import Broker

URL = os.environ.get("LOGSPHERE_TEST_KAFKA_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not URL, reason="LOGSPHERE_TEST_KAFKA_URL not set"),
]
GROUP = "itest-group"


async def _wait_for_group_coordinator(admin) -> None:
    """A fresh cluster creates its internal offsets topic lazily; until then every group
    request fails with GroupCoordinatorNotAvailable. That is the cluster warming up."""
    async with asyncio.timeout(60):
        while True:
            try:
                await admin.list_consumer_group_offsets("itest-warmup")
                return
            except Exception:
                await asyncio.sleep(1)


@pytest.fixture
async def topic():
    name = f"itest.{uuid.uuid4().hex[:12]}"
    admin = AIOKafkaAdminClient(bootstrap_servers=URL)
    await admin.start()
    config = {"max.message.bytes": "1048576"}
    await admin.create_topics(
        [
            NewTopic(name, num_partitions=3, replication_factor=1, topic_configs=config),
            NewTopic(f"{name}.dlq", num_partitions=1, replication_factor=1, topic_configs=config),
        ]
    )
    await _wait_for_group_coordinator(admin)
    yield name
    try:
        await admin.delete_topics([name, f"{name}.dlq"])
    finally:
        await admin.close()


def make(topic, **options) -> KafkaBroker:
    options.setdefault("session_timeout_seconds", 10.0)
    options.setdefault("timeout_seconds", 10.0)
    return KafkaBroker(URL, topic=topic, **options)


async def drain(broker, group, consumer, expected, *, commit=True, seconds=40):
    got = []
    async with asyncio.timeout(seconds):
        while len(got) < expected:
            for message in await broker.consume(group, consumer, max_messages=50, wait_seconds=1):
                got.append(message)
                if commit:
                    await broker.commit(group, consumer, message)
    return got


async def test_publish_consume_commit_and_lag(topic):
    broker = make(topic)
    assert isinstance(broker, Broker)
    try:
        await broker.ping()
        acks = [await broker.publish(f"t:p{i % 4}", f"v{i}".encode()) for i in range(30)]
        assert {a.partition for a in acks} <= {0, 1, 2}
        assert await broker.lag(GROUP) == 30
        got = await drain(broker, GROUP, "c1", 30)
        assert sorted(m.value for m in got) == sorted(f"v{i}".encode() for i in range(30))
        assert all(m.delivery_count == 1 for m in got)
        assert await broker.lag(GROUP) == 0
    finally:
        await broker.close()


async def test_per_key_order_is_kept(topic):
    broker = make(topic)
    try:
        for i in range(40):
            await broker.publish("tenant:project", str(i).encode())
        got = await drain(broker, GROUP, "c1", 40)
        assert [int(m.value) for m in got] == list(range(40))
    finally:
        await broker.close()


async def test_uncommitted_messages_are_redelivered_after_the_consumer_leaves(topic):
    first = make(topic)
    second = make(topic)
    try:
        for i in range(6):
            await first.publish(f"t:p{i}", str(i).encode())
        taken = await drain(first, GROUP, "c1", 6, commit=False)
        assert len(taken) == 6
        await first.release(GROUP, "c1")
        again = await drain(second, GROUP, "c2", 6, commit=False)
        assert sorted(m.value for m in again) == sorted(m.value for m in taken)
        for m in again:
            await second.commit(GROUP, "c2", m)
        assert await second.lag(GROUP) == 0
    finally:
        await first.close()
        await second.close()


async def test_commit_survives_a_new_process_resuming_the_group(topic):
    one = make(topic)
    try:
        for i in range(10):
            await one.publish(f"t:p{i}", str(i).encode())
        got = await drain(one, GROUP, "c1", 10)
        assert len(got) == 10
    finally:
        await one.close()
    extra = make(topic)
    try:
        for i in range(10, 13):
            await extra.publish(f"t:p{i}", str(i).encode())
    finally:
        await extra.close()
    two = make(topic)
    try:
        got = await drain(two, GROUP, "c9", 3)
        assert sorted(int(m.value) for m in got) == [10, 11, 12]
    finally:
        await two.close()


async def test_rebalance_between_two_members_loses_nothing(topic):
    a, b = make(topic), make(topic)
    seen: list[bytes] = []
    try:
        for i in range(60):
            await a.publish(f"t:p{i}", str(i).encode())

        async def worker(broker, name):
            while len({int(v) for v in seen}) < 60:
                for m in await broker.consume(GROUP, name, max_messages=10, wait_seconds=1):
                    try:
                        await broker.commit(GROUP, name, m)
                    except StaleOwner:
                        continue  # reassigned: the new owner reads it again
                    seen.append(m.value)

        async with asyncio.timeout(90):
            await asyncio.gather(worker(a, "a"), worker(b, "b"))
        assert {int(v) for v in seen} == set(range(60))
        assert await a.lag(GROUP) == 0
    finally:
        await a.close()
        await b.close()


async def test_stale_owner_cannot_commit_after_release(topic):
    broker = make(topic)
    try:
        await broker.publish("t:p", b"x")
        message = (await drain(broker, GROUP, "c1", 1, commit=False))[0]
        await broker.release(GROUP, "c1")
        with pytest.raises(StaleOwner):
            await broker.commit(GROUP, "c1", message)
    finally:
        await broker.close()


async def test_dead_letter_writes_the_dlq_with_headers_and_commits(topic):
    broker = make(topic)
    try:
        await broker.publish("t:p", b"poison")
        message = (await drain(broker, GROUP, "c1", 1, commit=False))[0]
        await broker.dead_letter(GROUP, "c1", message, "cannot parse")
        assert await broker.lag(GROUP) == 0
        reader = AIOKafkaConsumer(
            f"{topic}.dlq", bootstrap_servers=URL, auto_offset_reset="earliest", group_id=None
        )
        await reader.start()
        try:
            record = await asyncio.wait_for(reader.getone(), 20)
        finally:
            await reader.stop()
        headers = dict(record.headers)
        assert record.value == b"poison" and record.key == b"t:p"
        assert headers["logsphere-reason"] == b"cannot parse"
        assert headers["logsphere-offset"] == str(message.offset).encode()
    finally:
        await broker.close()


async def test_backlog_limit_blocks_publishing_until_the_group_catches_up(topic):
    broker = make(topic, max_backlog=5, backlog_group=GROUP, backlog_refresh_seconds=0.0)
    try:
        for i in range(5):
            await broker.publish(f"t{i}:p", b"x")
        with pytest.raises(BrokerUnavailable):
            await broker.publish("t:p", b"x")
        await drain(broker, GROUP, "c1", 5)
        await broker.publish("t:p", b"again")
    finally:
        await broker.close()


async def test_message_above_the_limit_is_refused_before_sending(topic):
    broker = make(topic, max_message_bytes=1000)
    try:
        with pytest.raises(BrokerUnavailable):
            await broker.publish("t:p", b"x" * 1001)
        assert await broker.lag(GROUP) == 0
    finally:
        await broker.close()


async def test_large_message_near_the_limit_round_trips(topic):
    broker = make(topic, max_message_bytes=900_000)
    try:
        payload = os.urandom(450_000).hex().encode()  # 900_000 bytes
        await broker.publish("t:p", payload)
        got = await drain(broker, GROUP, "c1", 1)
        assert got[0].value == payload
    finally:
        await broker.close()


async def test_concurrent_publishers_all_succeed(topic):
    broker = make(topic)
    try:
        await asyncio.gather(*(broker.publish(f"t:p{i % 7}", str(i).encode()) for i in range(200)))
        assert await broker.lag(GROUP) == 200
    finally:
        await broker.close()


async def test_unknown_topic_is_unavailable_not_a_crash():
    broker = make(f"missing.{uuid.uuid4().hex[:8]}", timeout_seconds=5.0)
    try:
        with pytest.raises(BrokerUnavailable):
            await broker.publish("t:p", b"x")
        with pytest.raises(BrokerUnavailable):
            await broker.ping()
    finally:
        await broker.close()


async def test_unreachable_broker_is_unavailable_and_fast():
    broker = KafkaBroker("127.0.0.1:1", timeout_seconds=2.0)
    try:
        with pytest.raises(BrokerUnavailable):
            async with asyncio.timeout(30):
                await broker.publish("t:p", b"x")
    finally:
        await broker.close()
