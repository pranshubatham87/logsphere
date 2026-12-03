import asyncio
import os
import subprocess
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError

from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import UsageRecorder
from logsphere.usage.recorder import SqlUsageRecorder
from logsphere.usage.tables import UsageBatch
from tests.usage.helpers import (
    T0,
    batch_ids,
    hourly,
    open_database,
    seed_project,
    total,
    url_for,
)

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
async def db(tmp_path):
    database = await open_database(tmp_path / "meta.db")
    yield database
    await database.close()


@pytest.fixture
async def project(db):
    return await seed_project(db)


def record(recorder, project, batch_id, events=1, byte_count=10, at=T0):
    tenant, project_id = project
    return recorder.record_batch(
        tenant_id=tenant, project_id=project_id, batch_id=batch_id,
        events=events, byte_count=byte_count, at=at,
    )


async def test_it_is_a_usage_recorder(db):
    assert isinstance(SqlUsageRecorder(db), UsageRecorder)


async def test_counts_a_batch_in_the_utc_hour_of_its_received_at(db, project):
    recorder = SqlUsageRecorder(db)
    await record(recorder, project, "a", events=3, byte_count=300, at=T0 + timedelta(minutes=59))
    await record(recorder, project, "b", events=2, byte_count=50, at=T0 + timedelta(minutes=61))
    assert await hourly(db, project[1]) == {T0: (3, 300), T0 + timedelta(hours=1): (2, 50)}


async def test_the_hour_is_taken_in_utc_whatever_the_offset(db, project):
    recorder = SqlUsageRecorder(db)
    plus_five = timezone(timedelta(hours=5, minutes=30))
    # 17:45 at +05:30 is 12:15 UTC.
    await record(recorder, project, "a", at=datetime(2026, 11, 30, 17, 45, tzinfo=plus_five))
    assert list(await hourly(db, project[1])) == [T0]


async def test_redelivery_never_counts_twice(db, project):
    recorder = SqlUsageRecorder(db)
    for _ in range(5):
        await record(recorder, project, "same", events=4, byte_count=40)
    assert await total(db, project[1]) == (4, 40)
    # Even if the redelivered batch claims other numbers or another hour: first one wins.
    await record(recorder, project, "same", events=9, byte_count=99, at=T0 + timedelta(hours=3))
    assert await total(db, project[1]) == (4, 40)


async def test_same_batch_id_in_two_projects_counts_in_both(db, project):
    other = await seed_project(db)
    recorder = SqlUsageRecorder(db)
    await record(recorder, project, "shared", events=1, byte_count=1)
    await record(recorder, other, "shared", events=2, byte_count=2)
    assert await total(db, project[1]) == (1, 1)
    assert await total(db, other[1]) == (2, 2)


async def test_nothing_to_count_writes_nothing(db, project):
    recorder = SqlUsageRecorder(db)
    await record(recorder, project, "empty", events=0, byte_count=0)
    assert await batch_ids(db, project[1]) == set()


@pytest.mark.parametrize(
    "bad",
    [
        {"events": -1}, {"byte_count": -1}, {"batch_id": ""}, {"batch_id": "x" * 129},
        {"at": datetime(2026, 11, 30, 12)},
    ],
)
async def test_invalid_arguments_are_rejected_without_writing(db, project, bad):
    arguments = {"batch_id": "ok", "events": 1, "byte_count": 1, "at": T0, **bad}
    with pytest.raises(ValueError):
        await SqlUsageRecorder(db).record_batch(
            tenant_id=project[0], project_id=project[1], **arguments
        )
    assert await batch_ids(db, project[1]) == set()


async def test_unknown_project_is_ignored_not_an_outage(db):
    recorder = SqlUsageRecorder(db)
    # Retrying cannot help, so this must neither raise Unavailable nor leave rows behind.
    await recorder.record_batch(
        tenant_id=uuid4(), project_id=uuid4(), batch_id="x", events=1, byte_count=1, at=T0
    )
    assert await batch_ids(db, uuid4()) == set()


async def test_counter_and_dedupe_are_one_transaction(db, project):
    """A failure after the dedupe row was written must leave neither row behind."""

    class Failing(SqlUsageRecorder):
        fail = True

        def _insert(self, model):
            if model.__tablename__ == "usage_hourly" and self.fail:
                raise OperationalError("stmt", {}, Exception("disk I/O error"))
            return super()._insert(model)

    recorder = Failing(db)
    with pytest.raises(Unavailable):
        await record(recorder, project, "a")
    assert await batch_ids(db, project[1]) == set()
    assert await total(db, project[1]) == (0, 0)
    recorder.fail = False
    await record(recorder, project, "a")  # the retry is not mistaken for a duplicate
    assert await total(db, project[1]) == (1, 10)


async def test_failure_inside_the_transaction_is_unavailable_and_rolls_back(db, project):
    class Failing(SqlUsageRecorder):
        async def _record(self, *args):
            async with self._db.transaction() as session:
                await session.execute(self._insert(UsageBatch).values(
                    project_id=args[0], batch_id=args[1], recorded_at=T0))
                raise OperationalError("stmt", {}, Exception("boom"))

    with pytest.raises(Unavailable):
        await record(Failing(db), project, "a")
    assert await batch_ids(db, project[1]) == set()


async def test_concurrent_recorders_on_separate_database_instances_share_one_file(tmp_path):
    path = tmp_path / "shared.db"
    first = await open_database(path)
    tenant, project_id = await seed_project(first)
    instances = [first] + [await open_database(path) for _ in range(5)]
    recorders = [SqlUsageRecorder(d) for d in instances]
    try:
        # 40 distinct batches, each delivered by every recorder at the same time, in
        # two different hours so that the upsert path and the insert path both race.
        async def deliver(recorder, number):
            await recorder.record_batch(
                tenant_id=tenant, project_id=project_id, batch_id=f"b{number}",
                events=2, byte_count=7, at=T0 + timedelta(hours=number % 2),
            )

        await asyncio.gather(*(deliver(r, n) for n in range(40) for r in recorders))
        assert await total(first, project_id) == (80, 280)
        assert await hourly(first, project_id) == {
            T0: (40, 140), T0 + timedelta(hours=1): (40, 140),
        }
        assert len(await batch_ids(first, project_id)) == 40
    finally:
        for database in instances:
            await database.close()


async def test_concurrent_recorders_in_separate_processes_lose_and_duplicate_nothing(tmp_path):
    path = tmp_path / "procs.db"
    db = await open_database(path)
    tenant, project_id = await seed_project(db)
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    # Ranges overlap: batches 10..29 are delivered by both processes.
    commands = [
        [sys.executable, str(Path(__file__).with_name("_record_process.py")), str(path),
         str(tenant), str(project_id), str(a), str(b)]
        for a, b in ((0, 30), (10, 40))
    ]
    processes = [
        subprocess.Popen(c, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for c in commands
    ]
    outputs = await asyncio.gather(*(asyncio.to_thread(p.communicate, None, 120) for p in processes))
    try:
        assert [p.returncode for p in processes] == [0, 0], [o[1][-500:] for o in outputs]
        assert await total(db, project_id) == (40, 400)
    finally:
        await db.close()


async def test_cleanup_is_bounded_and_keeps_recent_rows(db, project):
    now = [T0]
    recorder = SqlUsageRecorder(
        db, dedupe_retention_seconds=3600, cleanup_batch=10, clock=lambda: now[0],
        cleanup_interval_seconds=10**9,
    )
    for number in range(25):
        await record(recorder, project, f"old{number}")
    now[0] = T0 + timedelta(hours=2)
    await record(recorder, project, "fresh")
    assert await recorder.cleanup() == 10
    assert len(await batch_ids(db, project[1])) == 26 - 10
    assert await recorder.cleanup() == 10
    assert await recorder.cleanup() == 5
    assert await recorder.cleanup() == 0
    assert await batch_ids(db, project[1]) == {"fresh"}
    # Counters are never touched by cleanup.
    assert await total(db, project[1]) == (26, 260)
    # Within the window a redelivery is still ignored.
    await record(recorder, project, "fresh")
    assert await total(db, project[1]) == (26, 260)


async def test_cleanup_runs_by_itself_at_most_once_per_interval(db, project):
    now = [T0]
    tick = [0.0]
    recorder = SqlUsageRecorder(
        db, dedupe_retention_seconds=60, cleanup_batch=100, clock=lambda: now[0],
        cleanup_interval_seconds=30, monotonic=lambda: tick[0],
    )
    await record(recorder, project, "a")
    now[0] = T0 + timedelta(hours=1)
    await record(recorder, project, "b")  # first call ran cleanup at tick 0; interval not over
    assert await batch_ids(db, project[1]) == {"a", "b"}
    tick[0] = 31
    await record(recorder, project, "c")
    assert await batch_ids(db, project[1]) == {"b", "c"}


async def test_cleanup_failure_does_not_fail_the_recording(db, project):
    class BadCleanup(SqlUsageRecorder):
        async def cleanup(self):
            raise Unavailable("down")

    await record(BadCleanup(db), project, "a")
    assert await total(db, project[1]) == (1, 10)


async def test_unreachable_database_raises_unavailable(tmp_path):
    from logsphere.control_plane.db import Database

    broken = Database(url_for(tmp_path))  # a directory cannot be opened as a database
    try:
        with pytest.raises(Unavailable):
            await SqlUsageRecorder(broken).record_batch(
                tenant_id=uuid4(), project_id=uuid4(), batch_id="a", events=1,
                byte_count=1, at=T0,
            )
    finally:
        await broken.close()


async def test_postgresql_statements_are_atomic_upserts():
    """The SQL generated for PostgreSQL (not executed: no server here)."""
    statements = []

    class Result:
        rowcount = 1

    class Session:
        async def execute(self, statement):
            statements.append(str(statement.compile(dialect=postgresql.dialect())))
            return Result()

    class FakeDb:
        is_sqlite = False

        @asynccontextmanager
        async def transaction(self):
            yield Session()

    recorder = SqlUsageRecorder(FakeDb())  # type: ignore[arg-type]
    await record(recorder, (uuid4(), uuid4()), "a", events=3, byte_count=30)
    text = "\n".join(statements)
    assert "INSERT INTO usage_batches" in text
    assert "ON CONFLICT (project_id, batch_id) DO NOTHING" in text
    assert "ON CONFLICT (project_id, hour_start) DO UPDATE SET" in text
    assert "events = (usage_hourly.events + excluded.events)" in text
    assert "bytes = (usage_hourly.bytes + excluded.bytes)" in text
