from __future__ import annotations

import asyncio
import subprocess
import sys
import textwrap
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update

from logsphere.alerting import outbox as outbox_module
from logsphere.alerting.evaluator import AlertEvaluator
from logsphere.alerting.tables import (
    AlertHistory,
    AlertRule,
    AlertState,
    NotificationOutbox,
)
from logsphere.contracts.errors import StorageUnavailable, Unavailable
from logsphere.control_plane.db import Database
from tests.alerting.support import make_project, now, set_project_status, table_rows, write_events
from tests.alerting.test_api import create_destination, create_rule


class Clock:
    def __init__(self) -> None:
        # a little in the future: rules created after this point are already due
        self.at = datetime.now(UTC) + timedelta(seconds=20)

    def __call__(self) -> datetime:
        return self.at

    def advance(self, **kw) -> None:
        self.at += timedelta(**kw)


def evaluator(world, clock=None, **kw):
    kw.setdefault("evaluation_delay_seconds", 0)
    kw.setdefault("interval_seconds", 30)
    return AlertEvaluator(world.db, world.store, world.directory, clock=clock or now, **kw)


async def state_of(world, rule_id):
    rows = await table_rows(world.db, AlertState)
    return next(r for r in rows if str(r.rule_id) == rule_id)


async def setup_rule(world, clock, **overrides):
    async with world.client() as client:
        dest = await create_destination(world, client)
        dest2 = await create_destination(world, client)
        rule = await create_rule(world, client, destination_ids=[dest["id"], dest2["id"]], **overrides)
    return rule


async def test_fires_once_then_resolves_once(world):
    clock = Clock()
    rule = await setup_rule(world, clock)
    ev = evaluator(world, clock)
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=30))
    stats = await ev.run_once()
    assert stats.evaluated == 1 and stats.transitions == 1
    assert (await state_of(world, rule["id"])).state == "FIRING"
    # repeated evaluations while still breaching: no new notification (incident grouping)
    for _ in range(5):
        clock.advance(seconds=31)
        await ev.run_once()
    rows = await table_rows(world.db, NotificationOutbox)
    assert sorted(r.transition for r in rows) == ["FIRING", "FIRING"]  # 2 destinations, 1 fire
    # the logs age out of the window: resolves
    clock.advance(seconds=400)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "RESOLVED"
    rows = await table_rows(world.db, NotificationOutbox)
    assert sorted(r.transition for r in rows) == ["FIRING", "FIRING", "RESOLVED", "RESOLVED"]
    assert len({r.idempotency_key for r in rows}) == 4
    clock.advance(seconds=31)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "NORMAL"
    history = [(h.from_state, h.to_state) for h in await table_rows(world.db, AlertHistory) if h.kind == "transition"]
    assert history == [("NORMAL", "FIRING"), ("FIRING", "RESOLVED"), ("RESOLVED", "NORMAL")]


async def test_below_threshold_does_nothing_and_pending_with_for_seconds(world):
    clock = Clock()
    async with world.client() as client:
        rule = await create_rule(world, client, for_seconds=60)
    ev = evaluator(world, clock)
    await write_events(world.store, world.tenant, world.project, 5, at=clock.at - timedelta(seconds=10))
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "NORMAL"  # 5 is not greater than 5
    await write_events(world.store, world.tenant, world.project, 3, at=clock.at - timedelta(seconds=5))
    clock.advance(seconds=31)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "PENDING"
    clock.advance(seconds=31)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "PENDING"
    clock.advance(seconds=31)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "FIRING"


async def test_condition_semantics_use_the_search_filter(world):
    """Only matching logs count; other services and levels do not."""
    clock = Clock()
    async with world.client() as client:
        rule = await create_rule(
            world, client,
            condition={"field": "service", "operator": "in", "value": ["a", "b"]},
            threshold={"operator": "greater_than_or_equal", "value": 4},
        )
    at = clock.at - timedelta(seconds=20)
    await write_events(world.store, world.tenant, world.project, 2, at=at, service="a")
    await write_events(world.store, world.tenant, world.project, 1, at=at, service="b")
    await write_events(world.store, world.tenant, world.project, 50, at=at, service="c")
    await evaluator(world, clock).run_once()
    st = await state_of(world, rule["id"])
    assert st.state == "NORMAL" and st.last_value == 3


async def test_window_straddling_epoch_buckets_is_counted_exactly(world):
    """Window of 300s starting mid-bucket: events in both partial buckets count, outside ones do not."""
    clock = Clock()
    clock.at = datetime(2026, 3, 1, 12, 7, 30, tzinfo=UTC)  # not aligned to the 300s buckets
    async with world.client() as client:
        rule = await create_rule(world, client, window_seconds=300,
                                 threshold={"operator": "greater_than_or_equal", "value": 0})
    async with world.db.transaction() as session:
        await session.execute(update(AlertState).values(next_eval_at=datetime(2000, 1, 1, tzinfo=UTC)))
    end = clock.at
    for offset in (1, 100, 149, 150, 299):  # inside [end-300, end): bucket 12:05 and 12:00
        await write_events(world.store, world.tenant, world.project, 1, at=end - timedelta(seconds=offset))
    for offset in (301, 400):  # before the window
        await write_events(world.store, world.tenant, world.project, 1, at=end - timedelta(seconds=offset))
    await write_events(world.store, world.tenant, world.project, 1, at=end + timedelta(seconds=1))
    await evaluator(world, clock).run_once()
    assert (await state_of(world, rule["id"])).last_value == 5


async def test_evaluation_delay_shifts_the_window_into_the_past(world):
    clock = Clock()
    async with world.client() as client:
        rule = await create_rule(world, client, window_seconds=60,
                                 threshold={"operator": "greater_than_or_equal", "value": 0})
    await write_events(world.store, world.tenant, world.project, 4, at=clock.at - timedelta(seconds=5))
    await write_events(world.store, world.tenant, world.project, 2, at=clock.at - timedelta(seconds=40))
    await evaluator(world, clock, evaluation_delay_seconds=30).run_once()
    assert (await state_of(world, rule["id"])).last_value == 2


async def test_no_logs_rule_fires_after_a_full_window_and_resolves(world):
    clock = Clock()
    async with world.client() as client:
        dest = await create_destination(world, client)
        rule = await client.post(
            f"/v1/projects/{world.project}/alerts", headers=world.admin.headers,
            json={"name": "silent", "kind": "no_logs", "service": "payments", "window_seconds": 120,
                  "destination_ids": [dest["id"]], "cooldown_seconds": 0},
        )
    rule = rule.json()
    ev = evaluator(world, clock)
    await ev.run_once()  # brand new rule: no history yet, must not fire
    st = await state_of(world, rule["id"])
    assert st.state == "NORMAL" and st.last_evaluated_at is None
    clock.advance(seconds=121)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "FIRING"
    await write_events(world.store, world.tenant, world.project, 1, at=clock.at - timedelta(seconds=1), service="payments")
    clock.advance(seconds=31)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "RESOLVED"


async def test_store_outage_never_resolves_or_fires(world):
    clock = Clock()
    rule = await setup_rule(world, clock)
    ev = evaluator(world, clock)
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "FIRING"
    before = len(await table_rows(world.db, NotificationOutbox))

    real = world.store.aggregate

    async def down(*a, **k):
        raise StorageUnavailable("down")

    world.store.aggregate = down
    for _ in range(4):
        clock.advance(seconds=400)  # logs long gone from the window, but we cannot know
        stats = await ev.run_once()
        assert stats.errors <= 1
    st = await state_of(world, rule["id"])
    assert st.state == "FIRING" and st.last_error == "store_unavailable" and st.error_count >= 1
    assert st.lease_token is None
    assert len(await table_rows(world.db, NotificationOutbox)) == before
    world.store.aggregate = real
    clock.advance(seconds=3000)  # past any backoff
    await ev.run_once()
    st = await state_of(world, rule["id"])
    assert st.state == "RESOLVED" and st.last_error is None


async def test_store_hang_is_bounded_by_timeout(world):
    clock = Clock()
    rule = await setup_rule(world, clock)

    async def hang(*a, **k):
        await asyncio.sleep(3600)

    world.store.aggregate = hang
    ev = evaluator(world, clock, query_timeout_seconds=0.2, lease_seconds=5)
    stats = await asyncio.wait_for(ev.run_once(), 10)
    assert stats.errors == 1
    assert (await state_of(world, rule["id"])).last_error == "store_timeout"


async def test_directory_outage_and_database_outage(world):
    clock = Clock()
    rule = await setup_rule(world, clock)

    class DownDirectory:
        async def get_project_state(self, *a):
            raise Unavailable("down")

    ev = AlertEvaluator(world.db, world.store, DownDirectory(), clock=clock, evaluation_delay_seconds=0)
    stats = await ev.run_once()
    assert stats.projects_unavailable == 1 and stats.claimed == 0
    assert (await state_of(world, rule["id"])).state == "NORMAL"

    broken = Database(f"sqlite+aiosqlite:///{world.settings.database_url.split('///')[1]}")
    await broken.close()
    ev = AlertEvaluator(broken, world.store, world.directory, clock=clock)
    # a disposed engine reconnects; simulate a real failure instead
    def boom(*a, **k):
        raise Unavailable("db down")
    broken.read = boom
    with pytest.raises(Unavailable):
        await ev.run_once()
    stop = asyncio.Event()
    task = asyncio.create_task(ev.run_forever(stop))
    await asyncio.sleep(0.3)
    assert not task.done()  # the loop survives and backs off
    stop.set()
    await asyncio.wait_for(task, 5)


async def test_inactive_projects_are_ignored_without_state_change(world):
    clock = Clock()
    rule = await setup_rule(world, clock)
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
    await set_project_status(world.db, world.project, "pending_deletion")
    ev = evaluator(world, clock)
    stats = await ev.run_once()
    assert stats.skipped_inactive == 1 and stats.claimed == 0
    assert (await state_of(world, rule["id"])).state == "NORMAL"
    assert await table_rows(world.db, NotificationOutbox) == []
    await set_project_status(world.db, world.project, "active")
    clock.advance(seconds=30 * 10 + 1)  # recheck interval
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "FIRING"


async def test_disabled_and_deleted_rules_are_not_evaluated(world):
    clock = Clock()
    async with world.client() as client:
        a = await create_rule(world, client, name="a", enabled=False)
        b = await create_rule(world, client, name="b")
        await client.delete(f"/v1/alerts/{b['id']}", headers=world.admin.headers)
    stats = await evaluator(world, clock).run_once()
    assert stats.claimed == 0


async def test_work_per_cycle_is_bounded(world):
    clock = Clock()
    async with world.client() as client:
        for i in range(3):
            await create_rule(world, client, name=f"r{i}")
    ev = evaluator(world, clock, max_rules_per_cycle=2, concurrency=1)
    assert (await ev.run_once()).claimed == 2
    assert (await ev.run_once()).claimed == 1  # the third was due; the first two are not yet


async def test_two_evaluators_never_double_fire(world, settings):
    """Two instances (own engines) on one database file, repeated with scheduling jitter."""
    for round_ in range(5):
        clock = Clock()
        async with world.client() as client:
            dest = await create_destination(world, client)
            rule = await create_rule(world, client, name=f"r{round_}", destination_ids=[dest["id"]])
        await write_events(world.store, world.tenant, world.project, 20, at=clock.at - timedelta(seconds=5))
        db2 = Database(settings.database_url)
        ev1 = evaluator(world, clock, instance_id="one")
        ev2 = AlertEvaluator(db2, world.store, world.directory, clock=clock, evaluation_delay_seconds=0, instance_id="two")
        try:
            results = await asyncio.gather(*(e.run_once() for e in (ev1, ev2, ev1, ev2)))
        finally:
            await db2.close()
        assert sum(r.evaluated for r in results) >= 1
        rows = [o for o in await table_rows(world.db, NotificationOutbox) if str(o.alert_id) == rule["id"]]
        assert len(rows) == 1, round_
        fires = [h for h in await table_rows(world.db, AlertHistory)
                 if h.kind == "transition" and str(h.rule_id) == rule["id"]]
        assert len(fires) == 1
        async with world.client() as client:
            await client.delete(f"/v1/alerts/{rule['id']}", headers=world.admin.headers)
            await client.delete(f"/v1/destinations/{dest['id']}", headers=world.admin.headers)


async def test_expired_lease_is_taken_over_and_stale_holder_is_fenced(world):
    clock = Clock()
    rule = await setup_rule(world, clock)
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
    ev1 = evaluator(world, clock, instance_id="one", lease_seconds=60)
    jobs = await ev1._claim([uuid.UUID(rule["id"])], clock.at)  # claimed, then the instance "hangs"
    assert len(jobs) == 1
    ev2 = evaluator(world, clock, instance_id="two")
    assert (await ev2.run_once()).claimed == 0  # lease still valid
    clock.advance(seconds=61)
    assert (await ev2.run_once()).evaluated == 1  # takeover
    before = len(await table_rows(world.db, NotificationOutbox))
    stale = await ev1._apply(jobs[0], 100.0)  # the old holder wakes up
    assert stale is None
    assert len(await table_rows(world.db, NotificationOutbox)) == before


async def test_rule_change_during_evaluation_discards_the_result(world):
    clock = Clock()
    rule = await setup_rule(world, clock)
    ev = evaluator(world, clock)
    jobs = await ev._claim([uuid.UUID(rule["id"])], clock.at)
    async with world.client() as client:
        r = await client.patch(f"/v1/alerts/{rule['id']}", headers=world.admin.headers,
                               json={"threshold": {"operator": "greater_than", "value": 1}})
        assert r.status_code == 200
    assert await ev._apply(jobs[0], 99.0) is None
    assert (await state_of(world, rule["id"])).state == "NORMAL"
    assert await table_rows(world.db, NotificationOutbox) == []


async def test_crash_between_state_change_and_enqueue_loses_and_duplicates_nothing(world, monkeypatch):
    clock = Clock()
    rule = await setup_rule(world, clock)
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
    ev = evaluator(world, clock, lease_seconds=60)
    real = outbox_module.enqueue_for_rule
    calls = {"n": 0}

    async def crashing(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("process died after the state update, before the enqueue")
        return await real(*a, **k)

    import logsphere.alerting.evaluator as ev_module
    monkeypatch.setattr(ev_module, "enqueue_for_rule", crashing)
    with pytest.raises(RuntimeError):
        await ev._apply((await ev._claim([uuid.UUID(rule["id"])], clock.at))[0], 10.0)
    # all-or-nothing: neither the new state, nor history, nor outbox rows were saved
    st = await state_of(world, rule["id"])
    assert st.state == "NORMAL" and st.lease_token is not None
    assert await table_rows(world.db, NotificationOutbox) == []
    assert [h for h in await table_rows(world.db, AlertHistory) if h.kind == "transition"] == []
    clock.advance(seconds=61)  # lease expires, next cycle redoes the work
    await ev.run_once()
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "FIRING"
    rows = await table_rows(world.db, NotificationOutbox)
    assert len(rows) == 2 and len({r.idempotency_key for r in rows}) == 2  # one per destination


async def test_hard_process_kill_inside_the_transaction(world, tmp_path):
    """A separate process dies (os._exit) after the state UPDATE, before the outbox INSERT."""
    clock = Clock()
    rule = await setup_rule(world, clock)
    await write_events(world.store, world.tenant, world.project, 10, at=now() - timedelta(seconds=5))
    script = textwrap.dedent(
        f"""
        import asyncio, os, uuid
        from datetime import datetime, UTC
        import logsphere.alerting.evaluator as m
        from logsphere.alerting.evaluator import AlertEvaluator
        from logsphere.control_plane.db import Database
        from logsphere.control_plane.providers import SqlProjectDirectory
        from logsphere.storage.sqlite import SqliteLogStore
        async def die(*a, **k):
            os._exit(17)
        m.enqueue_for_rule = die
        async def main():
            db = Database({world.settings.database_url!r})
            ev = AlertEvaluator(db, SqliteLogStore({world.settings.store_sqlite_path!r}),
                                SqlProjectDirectory(db), evaluation_delay_seconds=0, lease_seconds=2,
                                query_timeout_seconds=1)
            await ev.run_once()
        asyncio.run(main())
        """
    )
    proc = subprocess.run([sys.executable, "-c", script], cwd=".", capture_output=True, timeout=60)
    assert proc.returncode == 17, proc.stderr.decode()[-500:]
    assert await table_rows(world.db, NotificationOutbox) == []
    assert (await state_of(world, rule["id"])).state == "NORMAL"
    await asyncio.sleep(2.2)  # real lease expiry; the survivor takes over
    survivor = AlertEvaluator(world.db, world.store, world.directory, evaluation_delay_seconds=0)
    await survivor.run_once()
    assert (await state_of(world, rule["id"])).state == "FIRING"
    assert len(await table_rows(world.db, NotificationOutbox)) == 2


async def test_deleting_a_firing_rule_resolves_and_stops_evaluation(world):
    clock = Clock()
    rule = await setup_rule(world, clock)
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
    ev = evaluator(world, clock)
    await ev.run_once()
    async with world.client() as client:
        await client.delete(f"/v1/alerts/{rule['id']}", headers=world.admin.headers)
    rows = await table_rows(world.db, NotificationOutbox)
    assert sorted(r.transition for r in rows) == ["FIRING", "FIRING", "RESOLVED", "RESOLVED"]
    clock.advance(seconds=60)
    assert (await ev.run_once()).claimed == 0


async def test_cooldown_in_the_database_flow(world):
    clock = Clock()
    async with world.client() as client:
        dest = await create_destination(world, client)
        rule = await create_rule(world, client, destination_ids=[dest["id"]], cooldown_seconds=3600)
    ev = evaluator(world, clock)
    for cycle in range(3):  # fire, resolve, fire again inside the cooldown
        await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
        await ev.run_once()
        clock.advance(seconds=400)
        await ev.run_once()
        clock.advance(seconds=31)
        await ev.run_once()
    rows = await table_rows(world.db, NotificationOutbox)
    assert [r.transition for r in rows].count("FIRING") == 1
    assert [r.transition for r in rows].count("RESOLVED") == 1
