"""Consume envelopes, store their events, then commit. At-least-once.

Rules:
- A message is committed only after its events are durably stored, or after it was
  durably dead-lettered, or when its project does not accept data any more.
- Within a partition nothing after a failed message is committed.
- An outage (broker, storage, directory, mappings, or any unexpected error from
  them) is retried forever with exponential backoff and never dead-letters.
- Only deterministic poison (unreadable or mismatched envelope, normalization crash,
  PermanentStorageError) is dead-lettered, after max_attempts. Attempts are counted in
  memory, so a restart starts again.
- A crash between write and commit redelivers; the store ignores the repeat.
- A project the directory does not know is an inconsistency (projects are never
  hard deleted), so it is retried like an outage and nothing is discarded. Dead
  letters expire, so quarantining could still lose accepted data. The cost: its
  partition waits until the directory is corrected, and the backlog grows.
- A mapping version that cannot be found is treated the same way. Mapping versions
  are immutable and ingestion stamps a batch with a version that existed when it was
  accepted, so "not found" is a lookup problem (a lagging replica, a restore, a bug),
  not a property of the batch; dead-lettering would delete accepted data after the
  dead letter retention. The cost is the same: head-of-line blocking of that partition
  (other projects on it too) until the mapping is available; see the metric
  logsphere_processing_failures_total{stage="mapping",kind="mapping_not_found"} and
  the blocked partitions gauge, which operators must alert on.
- Usage metering (optional recorder) is secondary: see the section "usage metering"
  below. It never blocks, delays beyond usage_timeout_seconds, dead-letters or loses
  log data.
- Project status is read again immediately before every write (one lookup per
  project in the batch). The deletion grace period must exceed by a wide margin
  those lookups plus the write, each limited by call_timeout_seconds.

Memory: one fetch asks for at most max_fetch_bytes divided by the largest message
the broker accepts (its max_message_bytes, else MAX_MESSAGE_BYTES), and at least
one message. While nothing received could progress, it asks for only
PROBE_MESSAGES, which still renews ownership. Healthy partitions are not starved
because a broker rotates and shares max_messages among a consumer's partitions,
as the SQLite and Kafka brokers do; a broker that always served the same
partition first would starve the others.

One run_once handles partitions concurrently and returns when all are done, so a
hanging dependency call delays the next round by at most call_timeout_seconds.
"""

from __future__ import annotations

import asyncio
import json
import random
import time
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, TypeVar

import structlog
from pydantic import ValidationError

from logsphere.contracts.errors import PermanentStorageError, StaleOwner
from logsphere.contracts.models import (
    ENVELOPE_SCHEMA_VERSION,
    EventEnvelope,
    FieldMapping,
    ProcessedEvent,
    ProjectState,
    ProjectStatus,
)
from logsphere.contracts.ports import (
    PROCESSING_GROUP,
    Broker,
    BrokerMessage,
    LogStore,
    MappingProvider,
    ProjectDirectory,
    UsageRecorder,
)
from logsphere.processing import metrics
from logsphere.processing.normalize import normalize_envelope

logger = structlog.get_logger("logsphere.processing")

T = TypeVar("T")

MAX_MESSAGE_BYTES = 16 * 1024 * 1024
PROBE_MESSAGES = 8
DEFAULT_MAX_FETCH_BYTES = 128 * 1024 * 1024
_MAPPING_CACHE_SIZE = 1000


class _Outage(Exception):
    def __init__(self, stage: str, cause: BaseException) -> None:
        super().__init__(stage)
        self.stage = stage
        self.error_type = type(cause).__name__


class _UnknownProject(Exception):
    """The directory has no such project although a message was accepted for it."""


class _MappingNotFound(Exception):
    """The mapping version an accepted batch was stamped with cannot be found."""


class _Poison(Exception):
    """reason is a fixed code and never contains customer data."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class _Usage:
    """One batch to count. Holds no customer data, only identifiers and sizes."""

    tenant_id: Any
    project_id: Any
    batch_id: str
    events: int
    byte_count: int
    at: datetime


@dataclass
class _Queued:
    usage: _Usage
    queued_at: float


@dataclass
class _Prepared:
    message: BrokerMessage
    events: list[ProcessedEvent]
    scope: tuple[Any, Any]
    dropped: int = 0
    usage: _Usage | None = None


@dataclass
class _Partition:
    failures: int = 0
    retry_at: float = 0.0
    poison_offset: int = -1
    poison_attempts: int = 0


@dataclass
class _Pass:
    """State for one partition during one round."""

    finished: int = 0
    pending: list[_Prepared] = field(default_factory=list)
    # Only spares lookups while preparing; every write checks again.
    projects: dict[tuple[Any, Any], ProjectState] = field(default_factory=dict)

    @property
    def pending_events(self) -> int:
        return sum(len(item.events) for item in self.pending)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _usage_of(envelope: EventEnvelope, raw_size: int) -> _Usage:
    """Events and bytes of an accepted batch (bytes: see logsphere.usage.tables)."""
    try:
        size = sum(
            len(json.dumps(item.data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            for item in envelope.events
        )
    except (ValueError, TypeError, RecursionError):
        # Cannot happen for data that came from JSON; the message size is an upper bound.
        size = raw_size
    return _Usage(
        envelope.tenant_id,
        envelope.project_id,
        envelope.batch_id,
        len(envelope.events),
        size,
        envelope.received_at,
    )


class ProcessingWorker:
    def __init__(
        self,
        *,
        broker: Broker,
        store: LogStore,
        mappings: MappingProvider,
        directory: ProjectDirectory,
        consumer_id: str,
        max_messages: int = 100,
        max_attempts: int = 5,
        backoff_base_seconds: float = 0.5,
        backoff_max_seconds: float = 30.0,
        call_timeout_seconds: float = 30.0,
        poll_seconds: float = 1.0,
        idle_seconds: float = 0.2,
        lag_interval_seconds: float = 5.0,
        max_batch_events: int = 1000,
        max_concurrent_partitions: int = 4,
        max_fetch_bytes: int = DEFAULT_MAX_FETCH_BYTES,
        usage: UsageRecorder | None = None,
        usage_timeout_seconds: float = 1.0,
        usage_max_pending: int = 10_000,
        usage_max_age_seconds: float = 6 * 3600.0,
        usage_drain_per_round: int = 100,
        usage_inline_max: int = 50,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        rng: random.Random | None = None,
    ) -> None:
        if min(max_messages, max_attempts, max_batch_events, max_fetch_bytes) < 1:
            raise ValueError("limits must be positive")
        if max_concurrent_partitions < 1 or not 0 < backoff_base_seconds <= backoff_max_seconds:
            raise ValueError("invalid concurrency or backoff")
        if usage_timeout_seconds <= 0 or usage_max_age_seconds <= 0:
            raise ValueError("invalid usage timeouts")
        if min(usage_max_pending, usage_drain_per_round, usage_inline_max) < 1:
            raise ValueError("usage limits must be positive")
        self._broker = broker
        self._store = store
        self._mappings = mappings
        self._directory = directory
        self.consumer_id = consumer_id
        largest = getattr(broker, "max_message_bytes", None) or MAX_MESSAGE_BYTES
        self._fetch_limit = max(1, min(max_messages, max_fetch_bytes // largest))
        self._probe = min(self._fetch_limit, PROBE_MESSAGES)
        self._max_attempts = max_attempts
        self._backoff_base = backoff_base_seconds
        self._backoff_max = backoff_max_seconds
        self._timeout = call_timeout_seconds
        self._poll = poll_seconds
        self._idle = idle_seconds
        self._lag_interval = lag_interval_seconds
        self._max_batch_events = max_batch_events
        self._concurrency = max_concurrent_partitions
        self._clock = clock
        self._monotonic = monotonic
        self._rng = rng or random.Random()
        self._partitions: dict[int, _Partition] = {}
        self._mapping_cache: OrderedDict[tuple[Any, Any, int], FieldMapping] = OrderedDict()
        self._fetch = self._fetch_limit
        self._consume_failures = 0
        self._consume_retry_at = 0.0
        self._stop: asyncio.Event | None = None
        self._usage = usage
        self._usage_timeout = usage_timeout_seconds
        self._usage_max_age = usage_max_age_seconds
        self._usage_drain_limit = usage_drain_per_round
        self._usage_inline_max = usage_inline_max
        self._usage_pending: deque[_Queued] = deque()
        self._usage_max_pending = usage_max_pending
        self._usage_failures = 0
        self._usage_retry_at = 0.0
        self._usage_draining = False
        self._usage_abandoned: set[asyncio.Task] = set()

    @property
    def usage_pending(self) -> int:
        """Batches stored but not yet counted (in memory only; lost if the process dies)."""
        return len(self._usage_pending)

    # -- loop ------------------------------------------------------------------------

    async def run_forever(self, stop: asyncio.Event) -> None:
        """Work until stop is set, finish the message in hand, then release ownership."""
        self._stop = stop
        next_lag = 0.0
        try:
            while not stop.is_set():
                try:
                    finished = await self.run_once(wait_seconds=self._poll)
                except Exception as exc:  # a bug must not end the worker silently
                    logger.error("processing_round_failed", error_type=type(exc).__name__)
                    finished = 0
                if self._monotonic() >= next_lag and not stop.is_set():
                    next_lag = self._monotonic() + self._lag_interval
                    await self._measure_lag()
                if finished == 0:
                    await self._sleep(self._idle_delay(), stop)
        finally:
            self._stop = None
            await self._drain_usage(final=True)
            await self._release()

    def _idle_delay(self) -> float:
        now = self._monotonic()
        if self._consume_retry_at > now:
            return self._consume_retry_at - now
        # Stay responsive and keep consuming (which renews ownership).
        waits = [state.retry_at - now for state in self._partitions.values() if state.retry_at > now]
        return max(0.01, min([self._idle, *waits]))

    @staticmethod
    async def _sleep(seconds: float, stop: asyncio.Event) -> None:
        try:
            async with asyncio.timeout(seconds):
                await stop.wait()
        except TimeoutError:
            pass

    async def _release(self) -> None:
        try:
            async with asyncio.timeout(self._timeout):
                await self._broker.release(PROCESSING_GROUP, self.consumer_id)
        except Exception as exc:
            # Ownership then ends when the broker's lease expires.
            logger.warning("processing_release_failed", error_type=type(exc).__name__)
        self._partitions.clear()

    async def _measure_lag(self) -> None:
        try:
            async with asyncio.timeout(self._timeout):
                metrics.LAG.set(await self._broker.lag(PROCESSING_GROUP))
        except Exception:
            metrics.FAILURES.labels("broker", "outage").inc()

    def _delay(self, failures: int) -> float:
        ceiling = min(self._backoff_max, self._backoff_base * 2 ** min(failures - 1, 30))
        return ceiling * self._rng.uniform(0.5, 1.0)

    async def run_once(self, wait_seconds: float = 0.0) -> int:
        """One round. Returns how many messages were finished (committed or dead-lettered)."""
        await self._drain_usage()
        if self._monotonic() < self._consume_retry_at:
            return 0
        try:
            async with asyncio.timeout(self._timeout + wait_seconds):
                messages = await self._broker.consume(
                    PROCESSING_GROUP,
                    self.consumer_id,
                    max_messages=self._fetch,
                    wait_seconds=wait_seconds,
                )
        except Exception as exc:
            self._consume_failures += 1
            self._consume_retry_at = self._monotonic() + self._delay(self._consume_failures)
            metrics.FAILURES.labels("broker", "outage").inc()
            logger.warning("processing_consume_failed", error_type=type(exc).__name__)
            return 0
        self._consume_failures = 0

        grouped: dict[int, list[BrokerMessage]] = {}
        for message in messages:
            grouped.setdefault(message.partition, []).append(message)
        now = self._monotonic()
        ready = {
            partition: sorted(items, key=lambda item: item.offset)
            for partition, items in grouped.items()
            if partition not in self._partitions or self._partitions[partition].retry_at <= now
        }

        limit = asyncio.Semaphore(self._concurrency)

        async def handle(partition: int, items: list[BrokerMessage]) -> int:
            async with limit:
                return await self._process_partition(partition, items)

        results = await asyncio.gather(*(handle(p, items) for p, items in ready.items()))
        now = self._monotonic()
        waiting = {p for p, state in self._partitions.items() if state.retry_at > now}
        metrics.BLOCKED_PARTITIONS.set(len(waiting))
        # Do not load a large batch just to discard it while everything seen is blocked.
        stuck = bool(grouped) and waiting.issuperset(grouped)
        self._fetch = self._probe if stuck else self._fetch_limit
        return sum(results)

    # -- one partition -----------------------------------------------------------------

    async def _process_partition(self, partition: int, messages: list[BrokerMessage]) -> int:
        round_ = _Pass()
        try:
            for message in messages:
                if self._stop is not None and self._stop.is_set():
                    break
                try:
                    prepared = await self._prepare(message, round_)
                except _Outage as exc:
                    if await self._flush(partition, round_):
                        self._back_off(partition, exc.stage, exc.error_type, message.offset)
                    return round_.finished
                except _Poison as exc:
                    # Dead-lettering commits, so everything earlier must be stored first.
                    if not await self._flush(partition, round_):
                        return round_.finished
                    if not await self._reject(partition, message, exc.reason, round_):
                        return round_.finished
                    continue
                round_.pending.append(prepared)
                if round_.pending_events >= self._max_batch_events:
                    if not await self._flush(partition, round_):
                        return round_.finished
            await self._flush(partition, round_)
        except Exception as exc:
            logger.error(
                "processing_partition_failed", partition=partition, error_type=type(exc).__name__
            )
            self._back_off(partition, "prepare", type(exc).__name__, -1)
        return round_.finished

    async def _call(self, stage: str, awaitable: Awaitable[T]) -> T:
        try:
            async with asyncio.timeout(self._timeout):
                return await awaitable
        except Exception as exc:
            raise _Outage(stage, exc) from None

    async def _prepare(self, message: BrokerMessage, round_: _Pass) -> _Prepared:
        if len(message.value) > MAX_MESSAGE_BYTES:
            raise _Poison("message_too_large")
        try:
            envelope = await asyncio.to_thread(EventEnvelope.model_validate_json, message.value)
        except (ValidationError, ValueError, RecursionError):
            raise _Poison("invalid_envelope") from None
        if envelope.schema_version != ENVELOPE_SCHEMA_VERSION:
            raise _Poison("unsupported_schema_version")
        if message.key != f"{envelope.tenant_id}:{envelope.project_id}":
            raise _Poison("key_mismatch")

        scope = (envelope.tenant_id, envelope.project_id)
        state = round_.projects.get(scope)
        if state is None:
            state = round_.projects[scope] = await self._project_state(scope)
        if state.status is not ProjectStatus.ACTIVE:
            return _Prepared(message, [], scope, dropped=len(envelope.events))

        usage = None
        if self._usage is not None:
            usage = await asyncio.to_thread(_usage_of, envelope, len(message.value))
        mapping = None
        if envelope.mapping_version is not None:
            mapping = await self._mapping(scope, envelope.mapping_version)
        try:
            events = await asyncio.to_thread(
                normalize_envelope, envelope, mapping, ingested_at=self._clock()
            )
        except MemoryError as exc:
            raise _Outage("prepare", exc) from None
        except Exception:
            raise _Poison("normalization_failed") from None
        return _Prepared(message, events, scope, usage=usage)

    async def _project_state(self, scope: tuple[Any, Any]) -> ProjectState:
        state = await self._call("directory", self._directory.get_project_state(*scope))
        if state is None:
            metrics.FAILURES.labels("directory", "unknown_project").inc()
            raise _Outage("directory", _UnknownProject())
        return state

    async def _drop_inactive(self, pending: list[_Prepared]) -> None:
        """Look the projects up again, right before their events are written."""
        for scope in dict.fromkeys(item.scope for item in pending if item.events):
            if (await self._project_state(scope)).status is ProjectStatus.ACTIVE:
                continue
            for item in pending:
                if item.scope == scope:
                    item.dropped += len(item.events)
                    item.events = []

    async def _mapping(self, scope: tuple[Any, Any], version: int) -> FieldMapping:
        key = (*scope, version)
        cached = self._mapping_cache.get(key)
        if cached is not None:
            self._mapping_cache.move_to_end(key)
            return cached
        mapping = await self._call("mapping", self._mappings.get_mapping(*scope, version))
        if mapping is None:
            # Processing without it could skip the customer's redaction rules, and the
            # batch was accepted with this version, so the lookup is what is wrong (a
            # lagging replica, a restore, a bug). Wait for it, never quarantine.
            metrics.FAILURES.labels("mapping", "mapping_not_found").inc()
            raise _Outage("mapping", _MappingNotFound())
        self._mapping_cache[key] = mapping  # versions are immutable
        if len(self._mapping_cache) > _MAPPING_CACHE_SIZE:
            self._mapping_cache.popitem(last=False)
        return mapping

    async def _flush(self, partition: int, round_: _Pass) -> bool:
        """Store and commit the pending messages. False means stop this partition."""
        pending, round_.pending = round_.pending, []
        if not pending:
            return True
        round_.projects.clear()
        try:
            await self._drop_inactive(pending)
            new = await self._write([event for item in pending for event in item.events])
        except _Outage as exc:
            self._back_off(partition, exc.stage, exc.error_type, pending[0].message.offset)
            return False
        except _Poison as exc:
            if len(pending) == 1:
                return await self._reject(partition, pending[0].message, exc.reason, round_)
            # Find the message the store rejects; earlier ones are stored on the way.
            for item in pending:
                round_.pending = [item]
                if not await self._flush(partition, round_):
                    return False
            return True
        # After the durable write and before the commit: a crash in between redelivers the
        # batch, and the recorder counts a batch only once. Never raises, never blocks long.
        await self._record_usage(pending)
        return await self._commit(partition, pending, new, round_)

    # -- usage metering ------------------------------------------------------------------
    #
    # Semantics: at-least-once delivery to the recorder, exactly-once counting through the
    # recorder's idempotency per (project_id, batch_id). A batch is handed to the recorder
    # after its events are stored and before its message is committed, so a crash in
    # between redelivers the message and the batch is counted on the second delivery.
    # Usage must never cost log data, so when the recorder fails the message is committed
    # anyway and the batch waits in a bounded in-memory queue that is retried with backoff.
    # That queue is lost if the process dies (usage is then undercounted, log data is not
    # lost), and the oldest entries are dropped when it is full or older than
    # usage_max_age_seconds; every such case is counted in logsphere_processing_usage_total.

    def _usage_outcome(self, outcome: str, count: int = 1) -> None:
        if count:
            metrics.USAGE.labels(outcome).inc(count)
        metrics.USAGE_PENDING.set(len(self._usage_pending))

    def _usage_failed(self, exc: BaseException) -> None:
        self._usage_failures += 1
        self._usage_retry_at = self._monotonic() + self._delay(self._usage_failures)
        logger.warning(
            "processing_usage_failed",
            error_type=type(exc).__name__,
            failures=self._usage_failures,
            pending=len(self._usage_pending),
        )

    def _enqueue_usage(self, items: list[_Usage]) -> None:
        now = self._monotonic()
        for usage in items:
            if len(self._usage_pending) >= self._usage_max_pending:
                self._usage_pending.popleft()
                self._usage_outcome("dropped_overflow")
            self._usage_pending.append(_Queued(usage, now))
        self._usage_outcome("buffered", len(items))

    def _abandon(self, task: asyncio.Task) -> None:
        """Stop waiting for a recorder call. It is cancelled, but a driver may not react
        at once (SQLite cannot interrupt its busy wait), so it is not awaited: the round
        must not be delayed by a dependency's own timeout. Its outcome is irrelevant:
        the batch is retried and counting is idempotent."""
        task.cancel()
        self._usage_abandoned.add(task)

        def reap(done: asyncio.Task) -> None:
            self._usage_abandoned.discard(done)
            if not done.cancelled():
                done.exception()  # mark as retrieved

        task.add_done_callback(reap)

    async def _send_usage(self, usage: _Usage, deadline: float) -> bool:
        """True when counted (or hopeless and dropped); False when it must be retried."""
        assert self._usage is not None
        loop = asyncio.get_running_loop()
        remaining = deadline - loop.time()
        if remaining <= 0:
            return False  # out of time for this round; not the recorder's fault
        task = loop.create_task(
            self._usage.record_batch(
                tenant_id=usage.tenant_id,
                project_id=usage.project_id,
                batch_id=usage.batch_id,
                events=usage.events,
                byte_count=usage.byte_count,
                at=usage.at,
            )
        )
        try:
            done, _ = await asyncio.wait({task}, timeout=remaining)
        except BaseException:
            self._abandon(task)
            raise
        if not done:
            self._abandon(task)
            self._usage_failed(TimeoutError())
            return False
        try:
            task.result()
        except ValueError:
            self._usage_outcome("dropped_rejected")
            logger.error("processing_usage_rejected")
            return True
        except Exception as exc:
            self._usage_failed(exc)
            return False
        self._usage_failures = 0
        self._usage_outcome("recorded")
        return True

    async def _record_usage(self, pending: list[_Prepared]) -> None:
        if self._usage is None:
            return
        items = [item.usage for item in pending if item.usage is not None and item.events]
        if not items:
            return
        # While the recorder is failing, do not even try inline: the drain probes it.
        if self._usage_failures:
            self._enqueue_usage(items)
            return
        inline, rest = items[: self._usage_inline_max], items[self._usage_inline_max :]
        deadline = asyncio.get_running_loop().time() + self._usage_timeout
        done = 0
        try:
            for usage in inline:
                if not await self._send_usage(usage, deadline):
                    break
                done += 1
        finally:
            # Also when cancelled (shutdown): keep what was not counted yet.
            self._enqueue_usage(inline[done:] + rest)

    async def _drain_usage(self, *, final: bool = False) -> None:
        """Retry queued batches, within one deadline. Never raises."""
        if self._usage is None or not self._usage_pending or self._usage_draining:
            return
        if not final and self._monotonic() < self._usage_retry_at:
            return
        self._usage_draining = True
        try:
            now = self._monotonic()
            while self._usage_pending and now - self._usage_pending[0].queued_at > self._usage_max_age:
                self._usage_pending.popleft()
                self._usage_outcome("dropped_expired")
            budget = self._usage_drain_limit
            deadline = asyncio.get_running_loop().time() + self._usage_timeout
            while self._usage_pending and budget > 0:
                budget -= 1
                head = self._usage_pending[0]
                if not await self._send_usage(head.usage, deadline):
                    break
                # Another task may have dropped the head meanwhile (overflow).
                if self._usage_pending and self._usage_pending[0] is head:
                    self._usage_pending.popleft()
            if final and self._usage_pending:
                self._usage_outcome("dropped_shutdown", len(self._usage_pending))
                logger.error("processing_usage_lost_at_shutdown", count=len(self._usage_pending))
                self._usage_pending.clear()
        finally:
            self._usage_draining = False
            metrics.USAGE_PENDING.set(len(self._usage_pending))

    async def _write(self, events: list[ProcessedEvent]) -> int:
        if not events:
            return 0
        try:
            async with asyncio.timeout(self._timeout):
                return await self._store.write_batch(events)
        except PermanentStorageError:
            raise _Poison("storage_rejected") from None
        except Exception as exc:
            raise _Outage("storage", exc) from None

    async def _commit(
        self, partition: int, pending: list[_Prepared], new: int, round_: _Pass
    ) -> bool:
        last = pending[-1].message
        try:
            async with asyncio.timeout(self._timeout):
                await self._broker.commit(PROCESSING_GROUP, self.consumer_id, last)
        except StaleOwner:
            self._lost(partition)
            return False
        except Exception as exc:
            # The data is stored; redelivery is harmless because writes are idempotent.
            self._back_off(partition, "commit", type(exc).__name__, last.offset)
            return False
        state = self._partitions.get(partition)
        if state is not None:
            state.failures = 0
            state.retry_at = 0.0
        events = sum(len(item.events) for item in pending)
        round_.finished += len(pending)
        metrics.MESSAGES.labels("committed").inc(len(pending))
        metrics.EVENTS.labels("stored").inc(new)
        metrics.EVENTS.labels("duplicate").inc(max(0, events - new))
        metrics.EVENTS.labels("dropped_inactive_project").inc(sum(i.dropped for i in pending))
        now = self._clock()
        for item in pending:
            if item.events:
                age = (now - item.events[0].received_at).total_seconds()
                metrics.FRESHNESS.observe(max(0.0, age))
        return True

    async def _reject(
        self, partition: int, message: BrokerMessage, reason: str, round_: _Pass
    ) -> bool:
        """Count a poison attempt and dead-letter when exhausted. False means stop."""
        state = self._partitions.setdefault(partition, _Partition())
        if state.poison_offset != message.offset:
            state.poison_offset, state.poison_attempts = message.offset, 0
        state.poison_attempts += 1
        metrics.FAILURES.labels("prepare", "poison").inc()
        if state.poison_attempts < self._max_attempts:
            state.retry_at = self._monotonic() + self._delay(state.poison_attempts)
            logger.warning(
                "processing_message_failed",
                partition=partition,
                offset=message.offset,
                reason=reason,
                attempt=state.poison_attempts,
            )
            return False
        try:
            async with asyncio.timeout(self._timeout):
                await self._broker.dead_letter(PROCESSING_GROUP, self.consumer_id, message, reason)
        except StaleOwner:
            self._lost(partition)
            return False
        except Exception as exc:
            self._back_off(partition, "dead_letter", type(exc).__name__, message.offset)
            return False
        logger.error(
            "processing_message_dead_lettered",
            partition=partition,
            offset=message.offset,
            reason=reason,
        )
        self._partitions.pop(partition, None)
        round_.finished += 1
        metrics.MESSAGES.labels("dead_lettered").inc()
        metrics.DEAD_LETTERS.labels(reason).inc()
        return True

    def _back_off(self, partition: int, stage: str, error_type: str, offset: int) -> None:
        state = self._partitions.setdefault(partition, _Partition())
        state.failures += 1
        delay = self._delay(state.failures)
        state.retry_at = self._monotonic() + delay
        metrics.FAILURES.labels(stage, "outage").inc()
        # Only the error type: dependency messages can quote customer data.
        logger.warning(
            "processing_retry_scheduled",
            partition=partition,
            offset=offset,
            stage=stage,
            error_type=error_type,
            failures=state.failures,
            delay_seconds=round(delay, 3),
        )

    def _lost(self, partition: int) -> None:
        self._partitions.pop(partition, None)
        metrics.MESSAGES.labels("stale_owner").inc()
        logger.warning("processing_partition_lost", partition=partition)
