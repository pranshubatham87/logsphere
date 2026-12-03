"""C: project deletion end to end. D: no accepted event is lost or duplicated."""

from __future__ import annotations

import asyncio
import contextlib
import random
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from logsphere import runtime
from logsphere.broker.sqlite import partition_for
from logsphere.contracts.ports import PROCESSING_GROUP
from logsphere_sdk import LogSphereClient
from tests.e2e import harness
from tests.e2e.harness import expect, serve, sql_rows, time_range

GRACE_SECONDS = 1.5


async def test_project_deletion_blocks_drops_backlog_and_removes_data(tmp_path):
    options = {
        "deletion_grace_seconds": GRACE_SECONDS,
        "deletion_poll_seconds": 0.1,
        "broker_lease_seconds": 5.0,
    }
    async with harness.platform(tmp_path, **options) as stack:
        doomed = await stack.tenant("doomed")
        keep_project = await stack.project(doomed.auth, doomed.org_id, "keep")
        keep_key = (await stack.api_key(doomed.auth, keep_project))["key"]
        saved = {"project_id": doomed.project_id, "name": "q", "query": {"search_text": "stored"}}
        expect(await stack.control.post("/v1/queries", json=saved, headers=doomed.auth), 201)

        await stack.accept(doomed.key, [{"event_id": f"stored-{i}"} for i in range(30)])
        await stack.accept(keep_key, [{"event_id": f"keep-{i}"} for i in range(10)])
        await stack.drain()
        assert len(stack.stored_ids(doomed.project_id)) == 30

        for i in range(4):
            await stack.accept(doomed.key, [{"event_id": f"backlog-{i}"}])
        await stack.accept(keep_key, [{"event_id": "keep-backlog"}])

        requested = time.monotonic()
        url = f"/v1/projects/{doomed.project_id}"
        accepted = expect(await stack.control.delete(url, headers=doomed.auth), 202).json()
        assert accepted["status"] == "pending_deletion"

        # At once: no ingestion, no queries, no new keys. The response did not delete data.
        response = expect(await stack.ingest(doomed.key, [{"event_id": "late"}]), 403)
        assert response.json()["error"]["retryable"] is False
        expect(await stack.search(doomed), 404)
        expect(
            await stack.query.get(
                "/v1/logs/stored-1",
                params={"project_id": doomed.project_id},
                headers=doomed.auth,
            ),
            404,
        )
        expect(
            await stack.control.post(f"{url}/api-keys", json={"name": "k"}, headers=doomed.auth),
            409,
        )
        expect(await stack.control.delete(url, headers=doomed.auth), 202)
        assert len(stack.stored_ids(doomed.project_id)) == 30

        # The backlog is finished without being written.
        await stack.drain()
        assert stack.stored_ids(doomed.project_id) == sorted(f"stored-{n}" for n in range(30))
        assert "keep-backlog" in stack.stored_ids(keep_project)
        assert await stack.dead_letters() == []

        # The real worker process body deletes the stored data after the grace period.
        stop = asyncio.Event()
        worker = asyncio.create_task(runtime.run_worker(stack.settings, stop))
        try:
            async with asyncio.timeout(20):
                while True:
                    elapsed = time.monotonic() - requested
                    rows = len(stack.stored_ids(doomed.project_id))
                    state = await stack.control.get(url, headers=doomed.auth)
                    if state.status_code == 404:
                        break
                    assert state.json()["status"] == "pending_deletion"
                    if elapsed < GRACE_SECONDS - 0.2:
                        assert rows == 30, "removed before the grace period ended"
                    await asyncio.sleep(0.05)
            assert time.monotonic() - requested >= GRACE_SECONDS
            assert stack.stored_ids(doomed.project_id) == []
            # Outlive the final sweep.
            metadata = stack.settings.database_url.split("///", 1)[1]
            swept = "SELECT COUNT(*) FROM projects WHERE swept_at IS NOT NULL"
            async with asyncio.timeout(20):
                while sql_rows(metadata, swept) != [(1,)]:
                    await asyncio.sleep(0.05)
        finally:
            stop.set()
            await asyncio.wait_for(worker, 30)

        assert stack.stored_ids(doomed.project_id) == []
        assert len(stack.stored_ids(keep_project)) == 11
        expect(await stack.ingest(doomed.key, [{"event_id": "much-later"}]), 403)
        await stack.accept(keep_key, [{"event_id": "keep-after"}])
        expect(await stack.search(doomed), 404)
        expect(await stack.search(doomed, project_id=keep_project), 200)
        listing = expect(await stack.control.get("/v1/projects", headers=doomed.auth), 200)
        assert doomed.project_id not in listing.text
        assert sql_rows(metadata, "SELECT COUNT(*) FROM saved_queries") == [(0,)]
        audit = expect(
            await stack.control.get(
                f"/v1/organizations/{doomed.org_id}/audit-events", headers=doomed.auth
            ),
            200,
        ).json()["data"]
        trail = {e["action"]: e for e in audit if e["project_id"] == doomed.project_id}
        assert {"project.deletion_requested", "project.deleted"} <= set(trail)
        assert trail["project.deleted"]["details"] == {"rows_removed": 30}


# -- D ---------------------------------------------------------------------------

THREADS = 8  # one project per thread, one project per broker partition
PER_THREAD = 300


class Switch:
    """The real broker and store of one worker, which can be killed in place."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.dead = False
        self.written: list[str] = []
        self.writes_until_death: int | None = None
        self.died = asyncio.Event()

    def broker(self, real):
        switch = self

        class Broker:
            def __getattr__(self, attribute):
                return getattr(real, attribute)

            async def consume(self, *args, **kwargs):
                await switch.check()
                return await real.consume(*args, **kwargs)

            async def commit(self, *args):
                await switch.check()
                return await real.commit(*args)

            async def release(self, *args):
                if not switch.dead:  # a killed process hands nothing back
                    await real.release(*args)

        return Broker()

    def store(self, real):
        switch = self

        class Store:
            def __getattr__(self, attribute):
                return getattr(real, attribute)

            async def write_batch(self, batch):
                await switch.check()
                new = await real.write_batch(batch)
                switch.written += [event.event_id for event in batch]
                if switch.writes_until_death is not None:
                    switch.writes_until_death -= 1
                    if switch.writes_until_death <= 0:
                        # Killed between the durable write and the commit.
                        switch.dead = True
                        switch.died.set()
                await switch.check()
                return new

        return Store()

    async def check(self) -> None:
        if self.dead:
            # A dead process makes no more progress.
            await asyncio.Event().wait()


async def projects_on_every_partition(stack, tenants) -> list[tuple]:
    """(tenant, project id, key) per partition, so every worker has real work."""
    found: dict[int, tuple] = {}
    partitions = stack.settings.broker_partitions
    for number in range(200):
        tenant = tenants[number % 2]
        project = await stack.project(tenant.auth, tenant.org_id, f"load-{number}")
        partition = partition_for(f"{tenant.org_id}:{project}", partitions)
        if partition not in found:
            key = (await stack.api_key(tenant.auth, project))["key"]
            found[partition] = (tenant, project, key)
        if len(found) == partitions:
            return [found[p] for p in range(partitions)]
    raise AssertionError("could not cover every partition")


async def test_no_event_is_lost_or_duplicated_with_two_workers_and_a_crash(tmp_path):
    async with harness.platform(tmp_path, broker_lease_seconds=1.5) as stack:
        tenants = [await stack.tenant(name, plan="enterprise") for name in ("load-a", "load-b")]
        projects = await projects_on_every_partition(stack, tenants)
        assert len(projects) == THREADS
        crashed = threading.Event()

        async with serve(stack.apps["ingestion"]) as url:

            def produce(number: int) -> tuple[bool, object]:
                pause = random.Random(number)
                client = LogSphereClient(
                    projects[number][2], url, max_batch_events=10, flush_interval=0.05,
                    backoff_base=0.05, backoff_max=0.5, max_attempts=30,
                )
                for i in range(PER_THREAD):
                    if i == PER_THREAD // 2:
                        # The rest arrives while the dead worker's partitions move.
                        assert crashed.wait(30)
                    assert client.emit({"event_id": f"t{number}-{i}", "message": "load"})
                    if i % 20 == 19:
                        time.sleep(pause.uniform(0.01, 0.08))
                return client.close(60), client.stats()

            stop_first, stop_second, stop_third = (asyncio.Event() for _ in range(3))
            first, second, third = Switch("first"), Switch("second"), Switch("third")

            async def run(switch: Switch, stop: asyncio.Event) -> None:
                async with stack.worker(
                    store=switch.store,
                    broker=switch.broker,
                    consumer_id=switch.name,
                    max_messages=8,
                    poll_seconds=0.05,
                    idle_seconds=0.02,
                    call_timeout_seconds=0.9,
                ) as worker:
                    await worker.run_forever(stop)

            second.writes_until_death = 5
            pool = ThreadPoolExecutor(THREADS, thread_name_prefix="producer")
            survivor = asyncio.create_task(run(first, stop_first))
            victim = asyncio.create_task(run(second, stop_second))
            replacement = None
            producers: list[asyncio.Task] = []
            owners = "SELECT COUNT(*) FROM group_partitions WHERE owner = ?"
            try:
                async with asyncio.timeout(15):
                    # Both workers share the partitions before any event is sent.
                    broker_file = stack.settings.broker_sqlite_path
                    await stack.lag()
                    while not (
                        sql_rows(broker_file, owners, ("first",)) == [(4,)]
                        and sql_rows(broker_file, owners, ("second",)) == [(4,)]
                    ):
                        await asyncio.sleep(0.02)
                # Their own threads: they block, and the workers need the default pool.
                loop = asyncio.get_running_loop()
                producers = [loop.run_in_executor(pool, produce, n) for n in range(THREADS)]
                # Kill the second worker in the middle of its work.
                async with asyncio.timeout(30):
                    await second.died.wait()
                victim.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await victim
                replacement = asyncio.create_task(run(third, stop_third))
                crashed.set()

                async with asyncio.timeout(60):
                    results = await asyncio.gather(*producers)
                    while await stack.lag():
                        assert not survivor.done() and not replacement.done()
                        await asyncio.sleep(0.05)
            finally:
                crashed.set()
                for stop in (stop_first, stop_second, stop_third):
                    stop.set()
                for task in (survivor, victim, replacement):
                    if task is not None:
                        if task is victim and not task.done():
                            task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await asyncio.wait_for(task, 20)
                await asyncio.gather(*producers, return_exceptions=True)
                pool.shutdown()

        for delivered, stats in results:
            assert delivered and stats.sent == PER_THREAD and stats.dropped_total == 0, stats
        assert await stack.broker.lag(PROCESSING_GROUP) == 0
        assert await stack.dead_letters() == []
        # All three workers did work, so partitions really were shared and moved.
        assert first.written and second.written and third.written
        handed_out = Counter(first.written + second.written + third.written)
        assert max(handed_out.values()) >= 2, "the crash caused no redelivery"

        for number, (tenant, project, _) in enumerate(projects):
            expected = Counter(f"t{number}-{i}" for i in range(PER_THREAD))
            assert Counter(stack.stored_ids(project)) == expected
            found = await stack.all_events(replace(tenant, project_id=project), page=100)
            assert Counter(e["event_id"] for e in found) == expected
        assert stack.rows("SELECT COUNT(*) FROM logs") == [(THREADS * PER_THREAD,)]
        expect(
            await stack.query.post(
                "/v1/logs/search",
                json={"project_id": tenants[0].project_id, "time_range": time_range()},
                headers=tenants[1].auth,
            ),
            404,
        )
