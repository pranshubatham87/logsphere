"""Kafka (or Redpanda) adapter built on aiokafka.

Verified against a single-node Apache Kafka 3.9.1 (KRaft) with tests/integration/test_kafka_real.py,
plus in-process fakes. NOT verified on a multi-broker cluster (replication, min.insync.replicas,
leader failover), SASL/TLS listeners, or Redpanda.

Required topic settings (this adapter does not create or check topics):

    logs.ingest and logs.ingest.dlq
        replication.factor >= 3
        min.insync.replicas >= 2        (the default of 1 lets acks=all succeed
                                         with a single copy)
        unclean.leader.election.enable = false
        max.message.bytes >= max_message_bytes + 8192
    logs.ingest
        cleanup.policy = delete
        retention.ms longer than the longest consumer outage to be survived.
        Kafka deletes by age whether or not a group committed the data, and a group
        that falls behind retention resumes at the oldest remaining offset.
    Broker settings
        auto.create.topics.enable = false

Guarantees: publish returns after all in-sync replicas acknowledged (acks=all with
the idempotent producer). Delivery is at least once. Differences from SqliteBroker:
    - delivery_count is kept in memory and restarts at 1 after a rebalance or restart.
    - The backlog limit is checked against a periodically refreshed lag reading, so
      it is approximate, and publishing continues if the lag cannot be read.
    - The per-tenant share of the backlog is counted by each publishing process for
      its own messages only: N processes allow one tenant up to N shares, a restart
      forgets the counts, and it is not enforced while the lag cannot be read. Kafka
      offers no per-tenant backlog limit. For a hard guarantee give large tenants
      their own topics, or keep ingestion quotas below processing capacity.
    - dead_letter is not atomic: a crash between the DLQ write and the commit
      repeats the DLQ record.
    - The idempotent producer removes duplicates from its own retries only. A client
      resending a request creates a second message.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import structlog
from aiokafka import (
    AIOKafkaConsumer,
    AIOKafkaProducer,
    ConsumerRebalanceListener,
    TopicPartition,
)
from aiokafka.admin import AIOKafkaAdminClient
from aiokafka.helpers import create_ssl_context
from aiokafka.errors import (
    CommitFailedError,
    IllegalGenerationError,
    IllegalStateError,
    KafkaError,
    RebalanceInProgressError,
    UnknownMemberIdError,
)

from logsphere.broker.limits import TenantBacklogFull, tenant_backlog_limit, tenant_of
from logsphere.contracts.errors import BrokerUnavailable, StaleOwner
from logsphere.contracts.ports import (
    INGEST_TOPIC,
    PROCESSING_GROUP,
    BrokerMessage,
    PublishAck,
)

logger = structlog.get_logger("logsphere.broker.kafka")

_RECORD_OVERHEAD = 8_192
_OWNERSHIP_ERRORS = (
    CommitFailedError,
    IllegalGenerationError,
    IllegalStateError,
    RebalanceInProgressError,
    UnknownMemberIdError,
)
_TRANSPORT_ERRORS = (KafkaError, OSError, TimeoutError)


def _unavailable() -> BrokerUnavailable:
    return BrokerUnavailable("The broker is unavailable", retry_after=1)


_PROTOCOLS = {"PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL"}
_MECHANISMS = {"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"}


def security_options(
    protocol: str = "PLAINTEXT",
    mechanism: str = "",
    username: str = "",
    password: str = "",
    cafile: str = "",
) -> dict[str, Any]:
    """aiokafka client options for the given security settings.

    Fails at construction for a combination that could only fail at the first
    connection, or worse, silently fall back to an unauthenticated or unencrypted one.
    Error messages never contain the password.
    """
    protocol = protocol.upper()
    if protocol not in _PROTOCOLS:
        raise ValueError(f"kafka_security_protocol must be one of {sorted(_PROTOCOLS)}")
    uses_tls = protocol in ("SSL", "SASL_SSL")
    uses_sasl = protocol in ("SASL_PLAINTEXT", "SASL_SSL")
    if cafile and not uses_tls:
        raise ValueError("kafka_ssl_cafile needs the SSL or SASL_SSL protocol")
    if (mechanism or username or password) and not uses_sasl:
        raise ValueError("kafka_sasl_* settings need the SASL_PLAINTEXT or SASL_SSL protocol")
    options: dict[str, Any] = {"security_protocol": protocol}
    if uses_sasl:
        mechanism = mechanism.upper()
        if mechanism not in _MECHANISMS:
            raise ValueError(f"kafka_sasl_mechanism must be one of {sorted(_MECHANISMS)}")
        if not username or not password:
            raise ValueError("kafka_sasl_username and kafka_sasl_password are required for SASL")
        options.update(
            sasl_mechanism=mechanism, sasl_plain_username=username, sasl_plain_password=password
        )
    if uses_tls:
        # The default context verifies the server certificate and host name.
        options["ssl_context"] = create_ssl_context(cafile=cafile or None)
    return options


def _discard_result(future: asyncio.Future) -> None:
    if not future.cancelled():
        future.exception()


@dataclass
class _Pending:
    offset: int
    key: str
    value: bytes
    deliveries: int = 0


@dataclass
class _Partition:
    generation: int
    # Fetched and not yet committed, in offset order.
    pending: deque[_Pending] = field(default_factory=deque)
    committed: int = 0
    # Highest position ever sent to Kafka; commits never go below it.
    attempted: int = 0


class _TenantBacklog:
    """This process's published and not yet committed messages, counted by tenant."""

    def __init__(self, limit: int, capacity: int) -> None:
        self.limit = limit
        self._capacity = capacity
        self.counts: Counter[str] = Counter()
        # partition -> (offset, tenant) in acknowledgement order
        self._offsets: dict[int, deque[tuple[int, str]]] = {}
        self._tracked = 0

    def reserve(self, tenant: str) -> None:
        """Counted before sending, so concurrent publishes cannot all slip through."""
        if self.counts[tenant] >= self.limit:
            raise TenantBacklogFull()
        self.counts[tenant] += 1

    def cancel(self, tenant: str) -> None:
        self.counts[tenant] -= 1
        if self.counts[tenant] <= 0:
            del self.counts[tenant]

    def stored(self, tenant: str, partition: int, offset: int) -> None:
        if self._tracked >= self._capacity:
            self.cancel(tenant)
            return
        self._offsets.setdefault(partition, deque()).append((offset, tenant))
        self._tracked += 1

    def committed(self, positions: dict[int, int]) -> None:
        for partition, position in positions.items():
            queue = self._offsets.get(partition)
            while queue and queue[0][0] < position:
                self.cancel(queue.popleft()[1])
                self._tracked -= 1

    def forget(self) -> None:
        """Stop counting acknowledged messages whose progress cannot be known."""
        for queue in self._offsets.values():
            for _, tenant in queue:
                self.cancel(tenant)
        self._offsets.clear()
        self._tracked = 0


class _Session(ConsumerRebalanceListener):
    """One group member. Rebalance callbacks are synchronous on the event loop."""

    def __init__(self, generations: Any) -> None:
        self.consumer: Any = None
        self.partitions: dict[TopicPartition, _Partition] = {}
        self.fetch_lock = asyncio.Lock()
        self.commit_lock = asyncio.Lock()
        self.cursor = 0
        self._generations = generations

    def on_partitions_revoked(self, revoked: Any) -> None:
        # Not waiting for in-flight commits avoids deadlocking the rebalance; Kafka
        # rejects a commit that arrives for an old group generation.
        for tp in revoked:
            self.partitions.pop(tp, None)

    def on_partitions_assigned(self, assigned: Any) -> None:
        self.partitions = {tp: _Partition(next(self._generations)) for tp in assigned}


class KafkaBroker:
    def __init__(
        self,
        bootstrap_servers: str,
        *,
        topic: str = INGEST_TOPIC,
        dlq_topic: str | None = None,
        max_message_bytes: int = 4 * 1024 * 1024,
        max_backlog: int | None = None,
        backlog_group: str = PROCESSING_GROUP,
        backlog_refresh_seconds: float = 5.0,
        max_tenant_share: float = 1.0,
        timeout_seconds: float = 10.0,
        session_timeout_seconds: float = 30.0,
        max_poll_interval_seconds: float = 300.0,
        client_options: dict[str, Any] | None = None,
        security_protocol: str = "PLAINTEXT",
        sasl_mechanism: str = "",
        sasl_username: str = "",
        sasl_password: str = "",
        ssl_cafile: str = "",
        producer_factory: Callable[..., Any] = AIOKafkaProducer,
        consumer_factory: Callable[..., Any] = AIOKafkaConsumer,
        admin_factory: Callable[..., Any] = AIOKafkaAdminClient,
    ) -> None:
        """Security settings and client_options are passed to every client.

        client_options win over the named security arguments.
        """
        if not bootstrap_servers:
            raise ValueError("bootstrap_servers is required")
        security = security_options(
            security_protocol, sasl_mechanism, sasl_username, sasl_password, ssl_cafile
        )
        self.topic = topic
        self.dlq_topic = dlq_topic or f"{topic}.dlq"
        self.max_message_bytes = max_message_bytes
        self.max_backlog = max_backlog
        self._tenants: _TenantBacklog | None = None
        if max_backlog is not None:
            limit = tenant_backlog_limit(max_backlog, max_tenant_share)
            if limit < max_backlog:
                self._tenants = _TenantBacklog(limit, max_backlog)
        self._backlog_group = backlog_group
        self._backlog_refresh = backlog_refresh_seconds
        self._timeout = timeout_seconds
        self._session_timeout_ms = int(session_timeout_seconds * 1000)
        self._max_poll_interval_ms = int(max_poll_interval_seconds * 1000)
        self._common = {
            **security,
            **(client_options or {}),
            "bootstrap_servers": bootstrap_servers,
            "request_timeout_ms": int(timeout_seconds * 1000),
        }
        self._producer_factory = producer_factory
        self._consumer_factory = consumer_factory
        self._admin_factory = admin_factory
        self._producer: Any = None
        self._probe: Any = None
        self._admin: Any = None
        self._client_lock = asyncio.Lock()
        self._sessions: dict[tuple[str, str], _Session] = {}
        self._session_lock = asyncio.Lock()
        self._generations = itertools.count(1)
        self._backlog: int | None = None
        self._backlog_checked: float | None = None
        self._closed = False

    # ---- Publish -------------------------------------------------------------

    async def publish(self, key: str, value: bytes) -> PublishAck:
        if len(value) > self.max_message_bytes:
            raise BrokerUnavailable("Message is larger than the broker limit")
        await self._check_backlog()
        tenant = tenant_of(key)
        # With the lag unknown, nothing would ever release the counts.
        tenants = self._tenants if self._backlog is not None else None
        if tenants:
            tenants.reserve(tenant)
        try:
            metadata = await self._send(self.topic, key.encode("utf-8"), value, None)
        except BaseException:
            if tenants:
                tenants.cancel(tenant)
            raise
        if tenants:
            tenants.stored(tenant, metadata.partition, metadata.offset)
        return PublishAck(partition=metadata.partition, offset=metadata.offset)

    async def _send(self, topic: str, key: bytes, value: bytes, headers: list | None) -> Any:
        try:
            async with asyncio.timeout(self._timeout):
                producer = await self._get_producer()
                delivery = await producer.send(topic, value=value, key=key, headers=headers)
                # Shielded: cancelling aiokafka's own future is not safe. On timeout
                # the record may still be written, and the caller is told it failed.
                delivery.add_done_callback(_discard_result)
                return await asyncio.shield(delivery)
        except _TRANSPORT_ERRORS as exc:
            logger.warning("kafka_publish_failed", error=type(exc).__name__)
            raise _unavailable() from exc

    async def _check_backlog(self) -> None:
        if self.max_backlog is None:
            return
        now = asyncio.get_running_loop().time()
        if self._backlog_checked is None or now - self._backlog_checked >= self._backlog_refresh:
            # Set before awaiting so that only one publish pays for the refresh.
            self._backlog_checked = now
            try:
                positions = await self._positions(self._backlog_group)
            except BrokerUnavailable:
                self._backlog = None
                if self._tenants:
                    self._tenants.forget()
                logger.warning("kafka_backlog_unknown")
            else:
                self._backlog = sum(max(0, end - done) for done, end in positions.values())
                if self._tenants:
                    self._tenants.committed({p: done for p, (done, _) in positions.items()})
        if self._backlog is not None and self._backlog >= self.max_backlog:
            raise BrokerUnavailable("Broker backlog is full", retry_after=5)

    # ---- Consume -------------------------------------------------------------

    async def consume(
        self, group: str, consumer_id: str, *, max_messages: int, wait_seconds: float
    ) -> list[BrokerMessage]:
        if max_messages < 1:
            raise ValueError("max_messages must be positive")
        session = await self._session(group, consumer_id)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, wait_seconds)
        async with session.fetch_lock:
            while True:
                remaining = max(0.0, deadline - loop.time())
                try:
                    await self._fetch(session, max_messages, remaining)
                except TimeoutError:
                    # A rebalance is taking longer than the caller wants to wait.
                    pass
                except (KafkaError, OSError) as exc:
                    logger.warning("kafka_consume_failed", error=type(exc).__name__)
                    await self.release(group, consumer_id)
                    raise _unavailable() from exc
                if self._sessions.get((group, consumer_id)) is not session:
                    return []
                messages = self._select(session, max_messages)
                if messages or loop.time() >= deadline:
                    return messages
                await asyncio.sleep(min(0.05, max(0.0, deadline - loop.time())))

    async def _fetch(self, session: _Session, max_messages: int, wait: float) -> None:
        """Poll once. Always polls, so a full buffer does not leave the group."""
        consumer = session.consumer
        share = -(-max_messages // max(1, len(session.partitions)))
        full = [tp for tp, s in session.partitions.items() if len(s.pending) >= share]
        room = [tp for tp, s in session.partitions.items() if len(s.pending) < share]
        if full:
            consumer.pause(*full)
        if room:
            consumer.resume(*room)
        has_data = any(s.pending for s in session.partitions.values())
        timeout_ms = 0 if has_data else int(min(wait, 0.5) * 1000)
        # asyncio.timeout keeps getmany in this task: records are never taken from the
        # consumer and then dropped by a cancellation between two tasks.
        async with asyncio.timeout(timeout_ms / 1000 + 1.0):
            batches = await consumer.getmany(timeout_ms=timeout_ms, max_records=max_messages)
        for tp, records in batches.items():
            state = session.partitions.get(tp)
            if state is None:
                # Not known as ours: rewind so that nothing is skipped.
                if records:
                    with contextlib.suppress(IllegalStateError):
                        consumer.seek(tp, records[0].offset)
                continue
            for record in records:
                state.pending.append(
                    _Pending(
                        offset=record.offset,
                        key=(record.key or b"").decode("utf-8", errors="replace"),
                        value=record.value or b"",
                    )
                )

    def _select(self, session: _Session, max_messages: int) -> list[BrokerMessage]:
        ordered = sorted(
            (tp for tp, s in session.partitions.items() if s.pending),
            key=lambda tp: tp.partition,
        )
        if not ordered:
            return []
        start = session.cursor % len(ordered)
        session.cursor += 1
        messages: list[BrokerMessage] = []
        for tp in ordered[start:] + ordered[:start]:
            state = session.partitions[tp]
            for item in itertools.islice(state.pending, max_messages - len(messages)):
                item.deliveries += 1
                messages.append(
                    BrokerMessage(
                        partition=tp.partition,
                        offset=item.offset,
                        key=item.key,
                        value=item.value,
                        delivery_count=item.deliveries,
                        generation=state.generation,
                    )
                )
            if len(messages) >= max_messages:
                break
        return messages

    # ---- Commit --------------------------------------------------------------

    def _owned(
        self, group: str, consumer_id: str, message: BrokerMessage
    ) -> tuple[_Session, TopicPartition, _Partition]:
        session = self._sessions.get((group, consumer_id))
        tp = TopicPartition(self.topic, message.partition)
        state = session.partitions.get(tp) if session else None
        if session is None or state is None or state.generation != message.generation:
            raise StaleOwner("The consumer no longer owns this partition")
        return session, tp, state

    async def commit(self, group: str, consumer_id: str, message: BrokerMessage) -> None:
        session, _, _ = self._owned(group, consumer_id, message)
        async with session.commit_lock:
            # Ownership may have changed while waiting for the lock.
            session, tp, state = self._owned(group, consumer_id, message)
            if message.offset + 1 <= state.committed:
                return
            position = max(message.offset + 1, state.attempted)
            state.attempted = position
            try:
                # aiokafka retries retriable commit errors without a limit.
                async with asyncio.timeout(self._timeout):
                    await session.consumer.commit({tp: position})
            except _OWNERSHIP_ERRORS as exc:
                session.partitions.pop(tp, None)
                raise StaleOwner("The partition was reassigned") from exc
            except _TRANSPORT_ERRORS as exc:
                logger.warning("kafka_commit_failed", error=type(exc).__name__)
                raise _unavailable() from exc
            state.committed = position
            while state.pending and state.pending[0].offset < position:
                state.pending.popleft()

    async def dead_letter(
        self, group: str, consumer_id: str, message: BrokerMessage, reason: str
    ) -> None:
        self._owned(group, consumer_id, message)
        headers = [
            ("logsphere-group", group.encode("utf-8")),
            ("logsphere-partition", str(message.partition).encode()),
            ("logsphere-offset", str(message.offset).encode()),
            ("logsphere-delivery-count", str(message.delivery_count).encode()),
            ("logsphere-reason", reason[:500].encode("utf-8", errors="replace")),
        ]
        await self._send(self.dlq_topic, message.key.encode("utf-8"), message.value, headers)
        await self.commit(group, consumer_id, message)

    async def release(self, group: str, consumer_id: str) -> None:
        async with self._session_lock:
            session = self._sessions.pop((group, consumer_id), None)
        if session is None:
            return
        session.partitions = {}
        try:
            async with asyncio.timeout(self._timeout):
                await session.consumer.stop()  # sends LeaveGroup
        except _TRANSPORT_ERRORS as exc:
            logger.warning("kafka_leave_failed", error=type(exc).__name__)

    # ---- Health and lifecycle ------------------------------------------------

    async def lag(self, group: str) -> int:
        positions = await self._positions(group)
        return sum(max(0, end - done) for done, end in positions.values())

    async def _positions(self, group: str) -> dict[int, tuple[int, int]]:
        """partition -> (first offset the group has not finished, end offset)."""
        try:
            async with asyncio.timeout(self._timeout):
                tps = await self._topic_partitions()
                probe = await self._get_probe()
                admin = await self._get_admin()
                committed = await admin.list_consumer_group_offsets(group, partitions=tps)
                beginning = await probe.beginning_offsets(tps)
                end = await probe.end_offsets(tps)
        except _TRANSPORT_ERRORS as exc:
            logger.warning("kafka_lag_failed", error=type(exc).__name__)
            raise _unavailable() from exc
        positions = {}
        for tp in tps:
            entry = committed.get(tp)
            if entry is None:
                # Kafka answers every requested partition (offset -1 when the group has
                # none). A missing one is a response aiokafka failed to decode, e.g. the
                # coordinator is still loading offsets after a restart: aiokafka then
                # returns an empty result instead of raising. Reading that as "nothing
                # committed" would report the whole topic as backlog.
                logger.warning("kafka_offsets_incomplete")
                raise _unavailable()
            position = entry.offset
            positions[tp.partition] = (max(position, beginning[tp]), end[tp])
        return positions

    async def ping(self) -> None:
        try:
            async with asyncio.timeout(self._timeout):
                tps = await self._topic_partitions()
                await (await self._get_probe()).end_offsets(tps[:1])
        except _TRANSPORT_ERRORS as exc:
            raise _unavailable() from exc

    async def close(self) -> None:
        self._closed = True
        for group, consumer_id in list(self._sessions):
            await self.release(group, consumer_id)
        clients = (self._producer, self._probe, self._admin)
        self._producer = self._probe = self._admin = None
        for client, method in zip(clients, ("stop", "stop", "close"), strict=True):
            if client is None:
                continue
            try:
                async with asyncio.timeout(self._timeout):
                    await getattr(client, method)()
            except _TRANSPORT_ERRORS as exc:
                logger.warning("kafka_close_failed", error=type(exc).__name__)

    # ---- Clients -------------------------------------------------------------

    async def _start(self, client: Any, stop: str = "stop") -> Any:
        try:
            await client.start()
        except BaseException:
            with contextlib.suppress(Exception):
                async with asyncio.timeout(1.0):
                    await getattr(client, stop)()
            raise
        return client

    async def _get_producer(self) -> Any:
        async with self._client_lock:
            self._check_open()
            if self._producer is None:
                self._producer = await self._start(
                    self._producer_factory(
                        **self._common,
                        acks="all",
                        enable_idempotence=True,
                        max_request_size=self.max_message_bytes + _RECORD_OVERHEAD,
                    )
                )
            return self._producer

    async def _get_probe(self) -> Any:
        async with self._client_lock:
            self._check_open()
            if self._probe is None:
                self._probe = await self._start(
                    self._consumer_factory(**self._common, enable_auto_commit=False)
                )
            return self._probe

    async def _get_admin(self) -> Any:
        async with self._client_lock:
            self._check_open()
            if self._admin is None:
                self._admin = await self._start(self._admin_factory(**self._common), "close")
            return self._admin

    async def _topic_partitions(self) -> list[TopicPartition]:
        producer = await self._get_producer()
        partitions = await producer.partitions_for(self.topic)
        if not partitions:
            raise _unavailable()
        return [TopicPartition(self.topic, p) for p in sorted(partitions)]

    async def _session(self, group: str, consumer_id: str) -> _Session:
        async with self._session_lock:
            self._check_open()
            session = self._sessions.get((group, consumer_id))
            if session is not None:
                return session
            session = _Session(self._generations)
            session_timeout = self._session_timeout_ms / 1000
            try:
                # start() waits for the group join, which can take a whole rebalance.
                async with asyncio.timeout(session_timeout + self._timeout):
                    # A join request is held open during a rebalance, so the client's
                    # request timeout must exceed the session timeout.
                    options = {
                        **self._common,
                        "request_timeout_ms": self._session_timeout_ms
                        + self._common["request_timeout_ms"],
                    }
                    consumer = self._consumer_factory(
                        **options,
                        group_id=group,
                        client_id=consumer_id,
                        enable_auto_commit=False,
                        auto_offset_reset="earliest",
                        session_timeout_ms=self._session_timeout_ms,
                        heartbeat_interval_ms=max(1, self._session_timeout_ms // 10),
                        max_poll_interval_ms=self._max_poll_interval_ms,
                        max_partition_fetch_bytes=self.max_message_bytes + _RECORD_OVERHEAD,
                    )
                    session.consumer = consumer
                    consumer.subscribe([self.topic], listener=session)
                    await self._start(consumer)
            except _TRANSPORT_ERRORS as exc:
                logger.warning("kafka_join_failed", error=type(exc).__name__)
                raise _unavailable() from exc
            self._sessions[(group, consumer_id)] = session
            return session

    def _check_open(self) -> None:
        if self._closed:
            raise BrokerUnavailable("The broker is closed")
