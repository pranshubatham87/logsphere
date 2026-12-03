"""Broker -> worker -> store seams, using the real SQLite broker."""

import uuid
from datetime import UTC, datetime

from logsphere.broker.limits import broker_message_limit
from logsphere.broker.sqlite import SqliteBroker
from logsphere.common.config import Settings
from logsphere.contracts.errors import StorageUnavailable
from logsphere.contracts.models import EnvelopeEvent, EventEnvelope, ProjectState, ProjectStatus
from logsphere.contracts.ports import PROCESSING_GROUP
from logsphere.processing.worker import ProcessingWorker

TENANT, PROJECT = uuid.uuid4(), uuid.uuid4()
KEY = f"{TENANT}:{PROJECT}"


def envelope(event_id="e1") -> bytes:
    return EventEnvelope(
        batch_id="b", request_id="r", tenant_id=TENANT, project_id=PROJECT, environment="prod",
        received_at=datetime.now(UTC), retention_days=3,
        events=(EnvelopeEvent(event_id=event_id, data={"message": "x"}),),
    ).model_dump_json().encode()


class Directory:
    def __init__(self, status=ProjectStatus.ACTIVE):
        self.status = status

    async def get_project_state(self, tenant_id, project_id):
        if self.status is None:
            return None
        return ProjectState(
            tenant_id=tenant_id, project_id=project_id, status=self.status, retention_days=3
        )


class Mappings:
    async def get_mapping(self, *args):
        return None


class Store:
    def __init__(self, error=None, after_write=None):
        self.written, self.error, self.after_write = [], error, after_write

    async def write_batch(self, events):
        if self.error:
            raise self.error
        self.written += [e.event_id for e in events]
        if self.after_write:
            self.after_write()
        return len(events)


def broker_at(path, **kwargs):
    options = dict(partitions=1, max_backlog=10_000, lease_seconds=30) | kwargs
    return SqliteBroker(path, **options)


async def test_unknown_project_does_not_silently_destroy_accepted_events(tmp_path):
    """Projects are never hard deleted, so None means e.g. the worker reads another or an
    empty metadata database (run_worker even creates the SQLite schema for it)."""
    broker = broker_at(tmp_path / "b.db")
    try:
        await broker.publish(KEY, envelope())
        store = Store()
        worker = ProcessingWorker(
            broker=broker, store=store, mappings=Mappings(), directory=Directory(None),
            consumer_id="w",
        )
        await worker.run_once()
        kept = (
            await broker.lag(PROCESSING_GROUP)
            + len(await broker.dead_letters(PROCESSING_GROUP))
            + len(store.written)
        )
        assert kept == 1, "a 202-accepted event was committed, not stored and not quarantined"
    finally:
        await broker.close()


async def test_project_state_is_rechecked_between_writes_of_one_pass(tmp_path):
    """The deletion grace period only bounds check-to-write if the check is recent."""
    broker = broker_at(tmp_path / "b.db")
    try:
        for number in range(5):
            await broker.publish(KEY, envelope(f"e{number}"))
        directory = Directory()
        store = Store(
            after_write=lambda: setattr(directory, "status", ProjectStatus.PENDING_DELETION)
        )
        worker = ProcessingWorker(
            broker=broker, store=store, mappings=Mappings(), directory=directory,
            consumer_id="w", max_batch_events=1,
        )
        await worker.run_once()
        assert store.written == ["e0"], f"written after deletion was visible: {store.written[1:]}"
    finally:
        await broker.close()


async def test_storage_outage_does_not_make_the_worker_load_unbounded_bytes(tmp_path):
    settings = Settings(_env_file=None, env="test", secret_key="x" * 32)
    broker = broker_at(tmp_path / "b.db", max_message_bytes=broker_message_limit(settings))
    fetched = []
    real_consume = broker.consume

    async def counting(*args, **kwargs):
        messages = await real_consume(*args, **kwargs)
        fetched.append(len(messages))
        return messages

    broker.consume = counting
    try:
        for number in range(900):
            await broker.publish(KEY, envelope(f"e{number}"))
        now = [0.0]
        worker = ProcessingWorker(
            broker=broker, store=Store(StorageUnavailable("down")), mappings=Mappings(),
            directory=Directory(), consumer_id="w", monotonic=lambda: now[0],
            backoff_base_seconds=10, backoff_max_seconds=10,
        )
        await worker.run_once()  # fails, the partition backs off
        for _ in range(8):
            now[0] += 0.2  # idle rounds while still backing off
            await worker.run_once()
        worst = max(fetched) * broker_message_limit(settings)
        assert worst <= 256 * 1024 * 1024, (
            f"blocked worker loads {max(fetched)} messages, up to {worst // 2**20} MiB per poll"
        )
    finally:
        await broker.close()
