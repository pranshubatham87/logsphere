"""B: usage metering is exact, also across a worker that dies between the store write and the commit.

Killing a real subprocess exactly between the durable write and the broker commit is not
practical, so the worker runs in this process, with the real SqliteBroker, SqliteLogStore and
SqlUsageRecorder on separate connections, and "dies" with a BaseException that no handler in the
worker may catch (the pattern of tests/e2e/test_resilience.py). The metadata, broker and log
files are the same ones the HTTP services use.
"""

from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta

import pytest

from logsphere.broker import create_broker
from logsphere.contracts.ports import PROCESSING_GROUP
from logsphere.control_plane.db import Database
from logsphere.control_plane.providers import SqlMappingProvider, SqlProjectDirectory
from logsphere.processing.worker import ProcessingWorker
from logsphere.storage import create_log_store
from logsphere.usage.recorder import SqlUsageRecorder
from tests.e2e import harness
from tests.e2e.harness import expect, now


class Crash(BaseException):
    """The process dies: nothing in the worker may catch it."""


class DiesBeforeCommit:
    def __init__(self, broker) -> None:
        self._broker = broker

    def __getattr__(self, name):
        return getattr(self._broker, name)

    async def commit(self, group, consumer_id, message):
        raise Crash

    async def release(self, group, consumer_id):
        """A dead process hands nothing back."""


class DiesBeforeRecording:
    """Dies after the store write, before the usage is recorded."""

    def __init__(self, recorder) -> None:
        self._recorder = recorder

    async def record_batch(self, **kwargs):
        raise Crash


@pytest.fixture
async def stack(tmp_path):
    async with harness.platform(tmp_path) as built:
        yield built


@asynccontextmanager
async def usage_worker(stack, consumer_id, *, broker=None, recorder=None, lease=1.0):
    settings = stack.settings.model_copy(update={"broker_lease_seconds": lease})
    real_broker = create_broker(settings)
    store = create_log_store(settings)
    db = Database(settings.database_url)
    real_recorder = SqlUsageRecorder(db)
    used_broker = broker(real_broker) if broker else real_broker
    worker = ProcessingWorker(
        broker=used_broker,
        store=store,
        mappings=SqlMappingProvider(db),
        directory=SqlProjectDirectory(db),
        consumer_id=consumer_id,
        usage=recorder(real_recorder) if recorder else real_recorder,
        backoff_base_seconds=0.01,
        backoff_max_seconds=0.05,
    )
    try:
        yield worker
    finally:
        try:
            await real_broker.release(PROCESSING_GROUP, consumer_id)
        except Exception:
            pass
        await real_broker.close()
        await store.close()
        await db.close()


def compact_size(event: dict) -> int:
    return len(json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


async def usage_of(stack, tenant, **params):
    params = {
        "from": (now() - timedelta(hours=2)).isoformat(),
        "to": (now() + timedelta(hours=1)).isoformat(),
        "interval": "hour",
        **params,
    }
    response = await stack.query.get(
        f"/v1/projects/{tenant.project_id}/usage", params=params, headers=tenant.auth
    )
    return expect(response, 200).json()


def batch(prefix: str, count: int) -> list[dict]:
    return [
        {
            "event_id": f"{prefix}-{i}",
            "message": f"{prefix} {i} é中",
            "level": "ERROR" if i % 2 else "INFO",
            "attributes": {"i": i, "tag": "x" * (i * 7)},
        }
        for i in range(count)
    ]


async def test_usage_matches_events_and_bytes_and_is_private(stack):
    mine = await stack.tenant("usage-a")
    theirs = await stack.tenant("usage-b")
    sent = batch("a", 7) + [{"message": "no id", "attributes": {"k": [1, 2, {"z": None}]}}]
    other = batch("b", 3)
    await stack.accept(mine.key, sent[:5])
    await stack.accept(mine.key, sent[5:])
    await stack.accept(theirs.key, other)

    # Nothing is counted before a worker has stored the events.
    assert (await usage_of(stack, mine))["totals"] == {"events": 0, "bytes": 0}

    async with usage_worker(stack, "w1") as worker:
        await stack.drain(worker)

    expected_bytes = sum(compact_size(e) for e in sent)
    result = await usage_of(stack, mine)
    assert result["totals"] == {"events": 8, "bytes": expected_bytes}
    assert sum(row["events"] for row in result["data"]) == 8
    assert [row for row in result["data"] if row["events"]], "the hour of the batch has counters"
    assert (await usage_of(stack, theirs))["totals"] == {"events": 3, "bytes": sum(map(compact_size, other))}
    assert len(await stack.all_events(mine)) == 8, "usage counts what search shows"

    # The same view by day.
    daily = await usage_of(stack, mine, interval="day", **{"from": (now() - timedelta(days=1)).isoformat()})
    assert daily["totals"]["events"] == 8

    # Another organization cannot read it: the same 404 as for a project that does not exist.
    stranger = await stack.query.get(f"/v1/projects/{mine.project_id}/usage", headers=theirs.auth)
    missing = await stack.query.get(f"/v1/projects/{uuid.uuid4()}/usage", headers=theirs.auth)
    assert stranger.status_code == 404 and missing.status_code == 404
    assert stranger.json()["error"]["code"] == missing.json()["error"]["code"]
    assert str(expected_bytes) not in stranger.text
    # Ingestion keys are not user credentials.
    key_response = await stack.query.get(f"/v1/projects/{mine.project_id}/usage", headers=harness.bearer(mine.key))
    assert key_response.status_code == 401
    assert (await stack.query.get(f"/v1/projects/{mine.project_id}/usage")).status_code == 401


async def test_the_same_batch_sent_twice_is_counted_once(stack):
    tenant = await stack.tenant("usage-dup")
    events = batch("d", 4)
    first = await stack.accept(tenant.key, events, idempotency_key="retry-1")
    second = await stack.accept(tenant.key, events, idempotency_key="retry-1")
    assert first["batch_id"] == second["batch_id"]
    async with usage_worker(stack, "w1") as worker:
        await stack.drain(worker)
    assert (await usage_of(stack, tenant))["totals"]["events"] == 4
    assert len(await stack.all_events(tenant)) == 4


@pytest.mark.parametrize("dies", ["before_commit", "before_recording"])
async def test_usage_stays_exact_when_the_worker_dies_between_store_write_and_commit(stack, dies):
    tenant = await stack.tenant(f"usage-{dies}")
    events = batch("c", 6)
    await stack.accept(tenant.key, events)

    kwargs = {"broker": DiesBeforeCommit} if dies == "before_commit" else {"recorder": DiesBeforeRecording}
    async with usage_worker(stack, "doomed", **kwargs) as doomed:
        with pytest.raises(Crash):
            await doomed.run_once()
    assert len(stack.stored_ids(tenant.project_id)) == 6, "the write happened before the death"
    assert await stack.lag() == 1, "nothing was committed"
    recorded = (await usage_of(stack, tenant))["totals"]
    # Before the commit the batch may or may not have been counted; never twice.
    assert recorded["events"] in (0, 6) and (recorded["events"] == 6) == (dies == "before_commit")

    # The restarted worker takes the lease over after it expires and redelivers the batch.
    async with usage_worker(stack, "successor") as successor:
        await stack.drain(successor, timeout=20)
    assert await stack.lag() == 0 and await stack.dead_letters() == []
    totals = (await usage_of(stack, tenant))["totals"]
    assert totals == {"events": 6, "bytes": sum(map(compact_size, events))}
    assert len(await stack.all_events(tenant)) == 6

    # A client that sends the same events again under a new batch is billed again (documented in
    # logsphere/usage/tables.py), while search still shows each event id once.
    again = await stack.accept(tenant.key, events, idempotency_key="later")
    async with usage_worker(stack, "third") as third:
        await stack.drain(third)
    assert (await usage_of(stack, tenant))["totals"]["events"] == 12, again
    assert len(await stack.all_events(tenant)) == 6
