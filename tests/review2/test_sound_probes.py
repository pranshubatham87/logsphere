"""Adversarial probes that PASS: areas the review attacked and found sound (kept as regression guards)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import select

from logsphere.alerting.evaluator import AlertEvaluator
from logsphere.alerting.secrets import SecretBox
from logsphere.alerting.tables import AlertHistory, AlertState, NotificationOutbox
from logsphere.contracts.errors import Unavailable
from logsphere.control_plane.db import Database
from logsphere.control_plane.tables import Organization, Project
from logsphere.notifications.worker import NotificationWorker
from logsphere.usage.recorder import SqlUsageRecorder
from logsphere.usage.tables import UsageHourly
from tests.alerting.support import SECRET, rule_payload, table_rows, write_events


async def _firing_rule(world, http):
    hook = await http.post(
        f"/v1/projects/{world.project}/destinations", headers=world.admin.headers,
        json={"type": "email", "name": "mail", "config": {"to": ["ops@example.org"]}},
    )
    rule = await http.post(
        f"/v1/projects/{world.project}/alerts", headers=world.admin.headers,
        json=rule_payload(destination_ids=[hook.json()["id"]]),
    )
    assert rule.status_code == 201, rule.text
    await write_events(world.store, world.tenant, world.project, 10, at=datetime.now(UTC) - timedelta(seconds=60))
    return rule.json()["id"]


def evaluator(world, store=None, **kwargs):
    return AlertEvaluator(world.db, store or world.store, world.directory, evaluation_delay_seconds=0, **kwargs)


async def test_two_evaluators_racing_for_one_rule_fire_exactly_once(world):
    async with world.client() as http:
        await _firing_rule(world, http)
    a, b = evaluator(world, instance_id="a"), evaluator(world, instance_id="b")
    await asyncio.gather(a.run_once(), b.run_once(), a.run_once(), b.run_once())
    outbox = await table_rows(world.db, NotificationOutbox)
    history = [h for h in await table_rows(world.db, AlertHistory) if h.kind == "transition"]
    assert len(outbox) == 1 and len(history) == 1


class _DownStore:
    async def aggregate(self, *args, **kwargs):
        raise Unavailable("store down")


async def test_a_store_outage_never_resolves_a_firing_rule(world):
    async with world.client() as http:
        rule_id = await _firing_rule(world, http)
    await evaluator(world).run_once()
    async with world.db.transaction() as session:  # make it due again
        state = await session.get(AlertState, __import__("uuid").UUID(rule_id))
        assert state.state == "FIRING"
        state.next_eval_at = datetime.now(UTC) - timedelta(seconds=1)
    down = evaluator(world, store=_DownStore())
    for _ in range(3):
        await down.run_once()
        async with world.db.transaction() as session:
            state = await session.get(AlertState, __import__("uuid").UUID(rule_id))
            state.next_eval_at = datetime.now(UTC) - timedelta(seconds=1)
    assert state.state == "FIRING"
    assert [o.transition for o in await table_rows(world.db, NotificationOutbox)] == ["FIRING"]


async def test_two_notification_workers_deliver_each_row_once(world):
    now = datetime.now(UTC)
    async with world.db.transaction() as session:
        for n in range(12):
            session.add(
                NotificationOutbox(
                    idempotency_key=f"k{n}", tenant_id=world.tenant, project_id=world.project,
                    alert_id=uuid4(), destination_id=uuid4(), destination_type="email",
                    transition="FIRING", subject="s", body="b", payload_json={}, status="pending",
                    attempts=0, next_attempt_at=now - timedelta(seconds=1), created_at=now,
                )
            )

    class Sender:
        calls: list[str] = []

        async def send(self, notification, config):
            Sender.calls.append(notification.idempotency_key)

    # Destinations do not exist, so rows die as destination_deleted without a send: use a stub config.
    class Worker(NotificationWorker):
        async def _load_config(self, item):
            return {"to": ["a@example.org"]}

    one, two = (Worker(world.db, Sender(), SecretBox(SECRET), batch_size=5) for _ in range(2))
    await asyncio.gather(*(w.run_once() for w in (one, two, one, two, one, two)))
    assert sorted(Sender.calls) == sorted(f"k{n}" for n in range(12))


async def test_usage_is_counted_once_under_concurrent_redelivery_from_two_processes(world):
    one, two = SqlUsageRecorder(world.db), SqlUsageRecorder(Database(world.settings.database_url))
    at = datetime.now(UTC)
    calls = [
        r.record_batch(tenant_id=world.tenant, project_id=world.project, batch_id="b1", events=5,
                       byte_count=100, at=at)
        for r in (one, two) * 10
    ]
    await asyncio.gather(*calls)
    rows = await table_rows(world.db, UsageHourly)
    assert [(r.events, r.bytes) for r in rows] == [(5, 100)]
    await two._db.close()
