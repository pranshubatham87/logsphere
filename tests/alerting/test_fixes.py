from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import update

import logsphere.alerting.evaluator as ev_module
from logsphere.alerting.maintenance import delete_project_alerting, purge_old
from logsphere.alerting.outbox import EMAIL_HOURLY_CAP_PER_PROJECT, enqueue_for_rule
from logsphere.alerting.tables import (
    AlertDestination,
    AlertHistory,
    AlertRule,
    AlertState,
    NotificationOutbox,
)
from logsphere.contracts.errors import Unavailable
from logsphere.notifications.ssrf import BlockedDestination, parse_url
from logsphere.notifications.worker import NotificationWorker, redrive_dead
from tests.alerting.support import SECRET, now, set_project_status, table_rows, write_events
from tests.alerting.test_api import create_destination, create_rule
from tests.alerting.test_evaluator import Clock, evaluator, setup_rule, state_of
from tests.notifications.test_worker import CountingSender, make_worker, queue, rows


async def test_late_announcement_of_a_cooldown_suppressed_incident(world):
    clock = Clock()
    async with world.client() as client:
        dest = await create_destination(world, client)
        rule = await create_rule(world, client, destination_ids=[dest["id"]], cooldown_seconds=600)
    ev = evaluator(world, clock)
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
    await ev.run_once()  # fires, notified
    clock.advance(seconds=400)
    await ev.run_once()  # resolved
    clock.advance(seconds=31)
    await ev.run_once()
    clock.advance(seconds=10)
    await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
    await ev.run_once()  # fires again inside the cooldown: suppressed
    assert [r.transition for r in await rows(world)].count("FIRING") == 1
    for _ in range(25):  # still broken for a long time
        clock.advance(seconds=31)
        await write_events(world.store, world.tenant, world.project, 10, at=clock.at - timedelta(seconds=5))
        await ev.run_once()
    fires = [r for r in await rows(world) if r.transition == "FIRING"]
    assert len(fires) == 2 and len({r.idempotency_key for r in fires}) == 2  # announced once, late


async def test_dead_rows_redrive_after_recovery_and_old_rows_die_by_age(world):
    await queue(world)
    clock = Clock()
    sender = CountingSender()
    sender.script = [Unavailable("x")] * 2
    worker = make_worker(world, sender, clock, max_attempts=2, backoff_base_seconds=1)
    for _ in range(3):
        await worker.run_once()
        clock.advance(minutes=5)
    (row,) = await rows(world)
    assert row.status == "dead" and row.last_error == "attempts_exhausted"
    assert await redrive_dead(world.db, project_id=world.project, now=clock.at) == 1
    assert (await make_worker(world, sender, clock).run_once()).delivered == 1
    assert await redrive_dead(world.db) == 0  # delivered rows are not touched


async def test_permanent_dead_rows_are_never_redriven_and_age_bound(world):
    await queue(world, 2)
    clock = Clock()
    sender = CountingSender()
    sender.script = [Unavailable("x")] * 4
    worker = make_worker(world, sender, clock, max_age_seconds=3600, backoff_base_seconds=1)
    await worker.run_once()
    clock.advance(hours=2)
    await worker.run_once()
    assert {r.last_error for r in await rows(world)} == {"age_exceeded"}
    async with world.db.transaction() as session:
        await session.execute(update(NotificationOutbox).values(last_error="rejected_by_receiver"))
    assert await redrive_dead(world.db) == 0


async def test_redrive_endpoint_is_admin_only_and_project_scoped(world):
    async with world.client() as client:
        url = f"/v1/projects/{world.project}/notifications/redrive"
        assert (await client.post(url, headers=world.viewer.headers)).status_code == 403
        r = await client.post(url, headers=world.admin.headers)
        assert r.status_code == 200 and r.json() == {"requeued": 0}


async def test_email_test_mail_is_capped_per_project(world):
    async with world.client() as client:
        ids = []
        for n in range(4):
            r = await client.post(f"/v1/projects/{world.project}/destinations", headers=world.admin.headers,
                                  json={"type": "email", "name": f"d{n}",
                                        "config": {"to": [f"v{n}x{i}@example.org" for i in range(10)]}})
            ids.append(r.json()["id"])
        codes = [(await client.post(f"/v1/destinations/{i}/test", headers=world.admin.headers)).status_code for i in ids]
    assert codes == [200, 200, 429, 429]


async def test_alert_mail_is_capped_per_project_and_hour(world):
    async with world.client() as client:
        dest = await create_destination(world, client)
        rule = await create_rule(world, client, destination_ids=[dest["id"]])
    t = now()
    async with world.db.transaction() as session:
        row = await session.get(AlertRule, UUID(rule["id"]))
        for i in range(EMAIL_HOURLY_CAP_PER_PROJECT + 20):
            await enqueue_for_rule(session, row, transition="FIRING", incident_id=f"i{i}", value=1, now=t)
            await session.flush()
    assert len(await rows(world)) == EMAIL_HOURLY_CAP_PER_PROJECT


async def test_webhook_path_tokens_are_masked(world):
    async with world.client() as client:
        d = await create_destination(world, client, "webhook", url="https://hooks.example.org/services/T/B/TOKEN?x=1", secret="s" * 20)
        assert d["config"]["url"] == "https://hooks.example.org/***"
        listing = await client.get(f"/v1/projects/{world.project}/destinations", headers=world.viewer.headers)
        assert "TOKEN" not in listing.text


def test_site_local_and_non_ascii_urls():
    with pytest.raises(BlockedDestination):
        parse_url("https://[fec0::1]/", allow_loopback=False)
    t = parse_url("https://example.org/héllo?q=ü", allow_loopback=False)
    t.path.encode("ascii")
    assert "%C3%A9" in t.path and "%C3%BC" in t.path
    assert parse_url("https://example.org/a%20b", allow_loopback=False).path == "/a%20b"


async def test_purge_is_bounded_and_deletes_only_old_finished_rows(world):
    await queue(world, 5)
    clock = Clock()
    await make_worker(world, CountingSender(), clock).run_once()
    old = now() - timedelta(days=30)
    async with world.db.transaction() as session:
        await session.execute(update(NotificationOutbox).values(finished_at=old))
        await session.execute(update(AlertHistory).values(at=old - timedelta(days=100)))
    before_hist = len(await table_rows(world.db, AlertHistory))
    first = await purge_old(world.db, batch_size=3)
    assert first == 6  # 3 history + 3 outbox: bounded per call
    total = first
    while (n := await purge_old(world.db, batch_size=3)):
        total += n
    assert total == before_hist + 5
    assert await rows(world) == [] and await table_rows(world.db, AlertHistory) == []


async def test_pending_rows_are_never_purged(world):
    await queue(world, 2)
    await purge_old(world.db, outbox_days=0, now=now() + timedelta(days=365))
    assert len(await rows(world)) == 2


async def test_delete_project_alerting_removes_everything(world):
    await queue(world, 2)
    async with world.db.transaction() as session:
        await delete_project_alerting(session, world.project)
    for model in (AlertRule, AlertDestination, AlertState, NotificationOutbox, AlertHistory):
        assert await table_rows(world.db, model) == []


async def test_seen_list_is_bounded(world, monkeypatch):
    clock = Clock()
    await setup_rule(world, clock)

    class Down:
        async def get_project_state(self, *a):
            raise Unavailable("x")

    monkeypatch.setattr(ev_module, "MAX_SEEN_PER_CYCLE", 1)
    ev = ev_module.AlertEvaluator(world.db, world.store, Down(), clock=clock)
    stats = await ev.run_once()
    assert stats.projects_unavailable == 1 and stats.claimed == 0


async def test_no_logs_does_not_fire_right_after_reactivation(world):
    clock = Clock()
    async with world.client() as client:
        r = await client.post(f"/v1/projects/{world.project}/alerts", headers=world.admin.headers,
                              json={"name": "silent", "kind": "no_logs", "service": "payments", "window_seconds": 120})
    rule = r.json()
    ev = evaluator(world, clock)
    clock.advance(seconds=200)
    await set_project_status(world.db, world.project, "pending_deletion")
    await ev.run_once()
    await set_project_status(world.db, world.project, "active")
    clock.advance(seconds=30 * 10 + 1)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "NORMAL"  # warming up again
    clock.advance(seconds=125)
    await ev.run_once()
    assert (await state_of(world, rule["id"])).state == "FIRING"
