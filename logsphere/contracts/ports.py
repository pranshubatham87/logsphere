"""Interfaces between components. The docstrings are binding guarantees."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from logsphere.contracts.models import (
    AccessContext,
    FieldMapping,
    Frozen,
    Principal,
    ProcessedEvent,
    ProjectState,
)
from logsphere.contracts.query import AggregateBucket, FieldInfo, LogQuery, SearchPage

INGEST_TOPIC = "logs.ingest"
PROCESSING_GROUP = "processing"


class PublishAck(Frozen):
    partition: int
    offset: int


class BrokerMessage(Frozen):
    partition: int
    offset: int
    key: str
    value: bytes
    # Starts at 1 and grows each time the same message is handed out again.
    delivery_count: int = 1
    # Ownership token. A commit with an outdated generation is rejected.
    generation: int = 0


@runtime_checkable
class Broker(Protocol):
    async def publish(self, key: str, value: bytes) -> PublishAck:
        """Return only after the message is durable.

        Raises BrokerUnavailable when it cannot be stored or the backlog is full.
        Never returns success for a message that may be lost on process crash.
        Messages with the same key go to the same partition, in publish order.
        """
        ...

    async def consume(
        self, group: str, consumer_id: str, *, max_messages: int, wait_seconds: float
    ) -> list[BrokerMessage]:
        """Return uncommitted messages from partitions owned by consumer_id.

        At any time one partition is owned by at most one consumer in a group.
        Messages of one partition come back in offset order, starting at the
        group's committed position, until committed.
        """
        ...

    async def commit(self, group: str, consumer_id: str, message: BrokerMessage) -> None:
        """Mark this message and all earlier ones in its partition as done.

        Raises StaleOwner if consumer_id no longer owns the partition.
        The committed position never moves backwards.
        """
        ...

    async def dead_letter(
        self, group: str, consumer_id: str, message: BrokerMessage, reason: str
    ) -> None:
        """Durably quarantine the message and commit it, atomically where possible.

        reason must not contain customer data.
        """
        ...

    async def release(self, group: str, consumer_id: str) -> None:
        """Give up all partitions so another consumer can take them immediately."""
        ...

    async def lag(self, group: str) -> int:
        """Number of messages published and not yet committed by the group."""
        ...

    async def ping(self) -> None: ...

    async def close(self) -> None: ...


@runtime_checkable
class LogStore(Protocol):
    async def write_batch(self, events: Sequence[ProcessedEvent]) -> int:
        """Durably and idempotently store events; return how many were new.

        Writing an already stored (tenant_id, project_id, event_id) must not
        create a second visible row. Raises StorageUnavailable (retry) or
        PermanentStorageError (do not retry).
        """
        ...

    async def search(self, query: LogQuery) -> SearchPage:
        """Only rows of query.tenant_id AND query.project_id, never expired rows."""
        ...

    async def get_event(
        self, tenant_id: UUID, project_id: UUID, event_id: str
    ) -> ProcessedEvent | None: ...

    async def fields(
        self, tenant_id: UUID, project_id: UUID, start: datetime, end: datetime, limit: int
    ) -> list[FieldInfo]:
        """Field names seen in the range; attribute names carry the attributes. prefix."""
        ...

    async def aggregate(
        self, query: LogQuery, interval_seconds: int, group_by: str | None
    ) -> list[AggregateBucket]:
        """Counts per time bucket (aligned to the Unix epoch), ordered by bucket."""
        ...

    async def delete_project(self, tenant_id: UUID, project_id: UUID) -> int: ...

    async def purge_expired(self, now: datetime) -> int: ...

    async def ping(self) -> None: ...

    async def close(self) -> None: ...


class BucketCost(Frozen):
    name: str
    cost: float
    rate: float
    capacity: float


class RateDecision(Frozen):
    allowed: bool
    limit_name: str | None = None
    retry_after_seconds: float = 0.0


@runtime_checkable
class RateLimiter(Protocol):
    async def acquire(self, key: str, costs: Sequence[BucketCost]) -> RateDecision:
        """Atomically take all costs or none (token buckets scoped by key).

        A cost larger than capacity is always refused. Raises Unavailable if the
        limiter state cannot be reached; the caller chooses the fallback.
        """
        ...

    async def close(self) -> None: ...


@runtime_checkable
class KeyVerifier(Protocol):
    async def verify(self, token: str) -> Principal:
        """Raises Unauthorized (unknown, malformed or revoked), Forbidden
        (project not active) or Unavailable. Revocation takes effect at once."""
        ...


@runtime_checkable
class ProjectAuthorizer(Protocol):
    async def authorize(self, token: str, project_id: UUID) -> AccessContext:
        """Authenticate a user access token for one project.

        Raises Unauthorized for bad tokens (ingestion keys are bad tokens here)
        and NotFound when the project does not exist OR belongs to an
        organization the user is not a member of, so ids cannot be probed.
        """
        ...


@runtime_checkable
class MappingProvider(Protocol):
    async def get_mapping(
        self, tenant_id: UUID, project_id: UUID, version: int
    ) -> FieldMapping | None:
        """Mapping versions are immutable. Raises Unavailable."""
        ...


@runtime_checkable
class UsageRecorder(Protocol):
    async def record_batch(
        self,
        *,
        tenant_id: UUID,
        project_id: UUID,
        batch_id: str,
        events: int,
        byte_count: int,
        at: datetime,
    ) -> None:
        """Count a stored batch once. Idempotent per (project_id, batch_id): redelivery
        must not count twice. `at` is the batch's received_at, so reprocessing lands in
        the same period. Raises Unavailable; callers must not lose log data because of it."""
        ...


class Notification(Frozen):
    destination_type: str  # "email" | "webhook"
    destination_id: UUID
    alert_id: UUID
    # Stable per state change: receivers can deduplicate retries on it.
    idempotency_key: str
    subject: str
    body: str
    payload: dict


@runtime_checkable
class NotificationSender(Protocol):
    async def send(self, notification: Notification, config: dict) -> None:
        """Deliver once or raise. Unavailable means retry later; any other exception
        means permanent failure. Must enforce timeouts and must never contact internal
        network addresses (webhooks)."""
        ...


@runtime_checkable
class ProjectDirectory(Protocol):
    async def get_project_state(self, tenant_id: UUID, project_id: UUID) -> ProjectState | None:
        """None if no such project for that tenant. Raises Unavailable."""
        ...
