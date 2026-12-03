"""In-memory fakes that obey the port docstrings, with switchable failures."""

import asyncio
import json
import zlib
from datetime import datetime, timezone
from uuid import UUID, uuid4

from logsphere.contracts.errors import BrokerUnavailable, StaleOwner
from logsphere.contracts.models import (
    EnvelopeEvent,
    EventEnvelope,
    FieldMapping,
    ProjectState,
    ProjectStatus,
)
from logsphere.contracts.ports import BrokerMessage, PublishAck

NOW = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)


class FakeBroker:
    """Partitioned log with ownership, generations and per group committed positions."""

    def __init__(self, partitions: int = 4) -> None:
        self.logs: list[list[tuple[str, bytes]]] = [[] for _ in range(partitions)]
        self.owners: dict[tuple[str, int], str] = {}
        self.generations: dict[tuple[str, int], int] = {}
        self.committed: dict[tuple[str, int], int] = {}
        self.deliveries: dict[tuple[str, int, int], int] = {}
        self.commits: list[tuple[int, int]] = []
        self.dead: list[tuple[int, int, bytes, str]] = []
        self.released: list[str] = []
        self.failing: set[str] = set()

    def _check(self, operation: str) -> None:
        if operation in self.failing:
            raise BrokerUnavailable("broker down")

    def partition_of(self, key: str) -> int:
        return zlib.crc32(key.encode()) % len(self.logs)

    def append(self, partition: int, key: str, value: bytes) -> int:
        self.logs[partition].append((key, value))
        return len(self.logs[partition]) - 1

    async def publish(self, key: str, value: bytes) -> PublishAck:
        self._check("publish")
        partition = self.partition_of(key)
        return PublishAck(partition=partition, offset=self.append(partition, key, value))

    async def consume(self, group, consumer_id, *, max_messages, wait_seconds):
        self._check("consume")
        queues = []
        for partition, log in enumerate(self.logs):
            slot = (group, partition)
            start = self.committed.get(slot, 0)
            if start >= len(log):
                continue
            if self.owners.get(slot) is None:
                self.owners[slot] = consumer_id
                self.generations[slot] = self.generations.get(slot, 0) + 1
            if self.owners[slot] == consumer_id:
                queues.append([(partition, offset) for offset in range(start, len(log))])
        picked = []
        while queues and len(picked) < max_messages:
            for queue in list(queues):
                if len(picked) >= max_messages:
                    break
                picked.append(queue.pop(0))
                if not queue:
                    queues.remove(queue)
        if not picked and wait_seconds:
            await asyncio.sleep(min(wait_seconds, 0.01))
        result = []
        for partition, offset in sorted(picked):
            count = self.deliveries.get((group, partition, offset), 0) + 1
            self.deliveries[(group, partition, offset)] = count
            key, value = self.logs[partition][offset]
            result.append(
                BrokerMessage(
                    partition=partition, offset=offset, key=key, value=value,
                    delivery_count=count, generation=self.generations[(group, partition)],
                )
            )
        return result

    def _own(self, group, consumer_id, message) -> tuple[str, int]:
        slot = (group, message.partition)
        if self.owners.get(slot) != consumer_id or self.generations[slot] != message.generation:
            raise StaleOwner()
        return slot

    async def commit(self, group, consumer_id, message):
        self._check("commit")
        slot = self._own(group, consumer_id, message)
        self.committed[slot] = max(self.committed.get(slot, 0), message.offset + 1)
        self.commits.append((message.partition, message.offset))

    async def dead_letter(self, group, consumer_id, message, reason):
        self._check("dead_letter")
        slot = self._own(group, consumer_id, message)
        self.dead.append((message.partition, message.offset, message.value, reason))
        self.committed[slot] = max(self.committed.get(slot, 0), message.offset + 1)

    async def release(self, group, consumer_id):
        self.released.append(consumer_id)
        for slot, owner in list(self.owners.items()):
            if slot[0] == group and owner == consumer_id:
                del self.owners[slot]

    def steal(self, group, partition, thief) -> None:
        self.owners[(group, partition)] = thief
        self.generations[(group, partition)] = self.generations.get((group, partition), 0) + 1

    async def lag(self, group):
        return sum(len(log) - self.committed.get((group, p), 0) for p, log in enumerate(self.logs))

    def position(self, partition: int) -> int:
        return self.committed.get(("processing", partition), 0)

    async def ping(self):
        pass

    async def close(self):
        pass


class FakeDirectory:
    def __init__(self) -> None:
        self.states: dict[tuple[UUID, UUID], ProjectState] = {}
        self.error: Exception | None = None

    def add(self, tenant_id, project_id, status=ProjectStatus.ACTIVE) -> None:
        self.states[(tenant_id, project_id)] = ProjectState(
            tenant_id=tenant_id, project_id=project_id, status=status, retention_days=7
        )

    async def get_project_state(self, tenant_id, project_id):
        if self.error:
            raise self.error
        return self.states.get((tenant_id, project_id))


class FakeMappings:
    def __init__(self) -> None:
        self.versions: dict[tuple[UUID, UUID, int], FieldMapping] = {}
        self.error: Exception | None = None
        self.calls = 0

    def add(self, tenant_id, project_id, mapping: FieldMapping) -> None:
        self.versions[(tenant_id, project_id, mapping.version)] = mapping

    async def get_mapping(self, tenant_id, project_id, version):
        self.calls += 1
        if self.error:
            raise self.error
        return self.versions.get((tenant_id, project_id, version))


def envelope(tenant_id, project_id, *datas, **changes) -> EventEnvelope:
    batch = changes.pop("batch_id", uuid4().hex)
    values = {
        "batch_id": batch,
        "request_id": "req_platform",
        "tenant_id": tenant_id,
        "project_id": project_id,
        "environment": "production",
        "received_at": NOW,
        "retention_days": 7,
        "events": tuple(
            EnvelopeEvent(event_id=f"{batch}-{i}", data=data) for i, data in enumerate(datas)
        ),
    }
    values.update(changes)
    return EventEnvelope(**values)


def encode(item: EventEnvelope) -> tuple[str, bytes]:
    # json.dumps rather than pydantic so that tests can carry hostile values.
    return f"{item.tenant_id}:{item.project_id}", json.dumps(item.model_dump(mode="json")).encode()
