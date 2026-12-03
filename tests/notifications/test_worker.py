from __future__ import annotations

import asyncio
from collections import Counter
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select

from logsphere.alerting.secrets import SecretBox
from logsphere.alerting.tables import AlertDestination, AlertHistory, AlertRule, NotificationOutbox
from logsphere.common.smtp import MailError
from logsphere.contracts.errors import Unavailable
from logsphere.control_plane.db import Database
from logsphere.notifications.errors import PermanentDeliveryError
from logsphere.notifications.senders import CompositeSender, EmailSender
from logsphere.notifications.worker import NotificationWorker
from tests.alerting.support import SECRET, now, table_rows
from tests.alerting.test_api import create_destination, create_rule


class Clock:
    def __init__(self) -> None:
        self.at = datetime.now(UTC) + timedelta(seconds=30)

    def __call__(self) -> datetime:
        return self.at

    def advance(self, **kw) -> None:
        self.at += timedelta(**kw)


class CountingSender:
    def __init__(self) -> None:
        self.sent: list[str] = []
        self.configs: list[dict] = []
        self.script: list = []  # exceptions or None, consumed in order; empty means success
        self.delay = 0.0

    async def send(self, notification, config) -> None:
        if self.delay:
            await asyncio.sleep(self.delay)
        self.sent.append(notification.idempotency_key)
        self.configs.append(config)
        if self.script:
            outcome = self.script.pop(0)
            if outcome is not None:
                raise outcome


def box() -> SecretBox:
    return SecretBox(SECRET)


def make_worker(world, sender, clock=None, db=None, **kw):
    kw.setdefault("lease_seconds", 30)
    kw.setdefault("random_fraction", lambda: 1.0)
    return NotificationWorker(db or world.db, sender, box(), clock=clock or now, **kw)


async def queue(world, n=1, kind="webhook", clock=None):
    """n outbox rows for one real destination (and its rule)."""
    async with world.client() as client:
        if kind == "webhook":
            dest = await create_destination(world, client, "webhook", url="http://127.0.0.1:9/x", secret="s" * 20)
        else:
            dest = await create_destination(world, client)
        rule = await create_rule(world, client, destination_ids=[dest["id"]])
    async with world.db.transaction() as session:
        for i in range(n):
            session.add(NotificationOutbox(
                idempotency_key=f"{rule['id']}:inc{i}:FIRING:{dest['id']}",
                tenant_id=world.tenant, project_id=world.project,
                alert_id=__import__("uuid").UUID(rule["id"]),
                destination_id=__import__("uuid").UUID(dest["id"]), destination_type=dest["type"],
                transition="FIRING", subject="s", body="b", payload_json={"incident_id": f"inc{i}", "state": "FIRING"},
                status="pending", attempts=0, next_attempt_at=now() - timedelta(seconds=1), created_at=now(),
            ))
    return dest, rule


async def rows(world):
    return await table_rows(world.db, NotificationOutbox)


async def test_delivery_marks_row_and_writes_history_and_decrypts_secret(world):
    await queue(world)
    sender = CountingSender()
    stats = await make_worker(world, sender, Clock()).run_once()
    assert (stats.claimed, stats.delivered) == (1, 1)
    (row,) = await rows(world)
    assert row.status == "delivered" and row.finished_at and row.attempts == 1 and row.lease_token is None
    assert sender.configs[0] == {"url": "http://127.0.0.1:9/x", "secret": "s" * 20}
    history = [h for h in await table_rows(world.db, AlertHistory) if h.kind == "notification"]
    assert history[0].detail["status"] == "delivered" and history[0].detail["attempts"] == 1
    # nothing left to do
    assert (await make_worker(world, sender, Clock()).run_once()).claimed == 0
    assert len(sender.sent) == 1


async def test_unavailable_is_retried_with_backoff_then_delivered(world):
    await queue(world)
    clock = Clock()
    sender = CountingSender()
    sender.script = [Unavailable("x"), Unavailable("x")]
    worker = make_worker(world, sender, clock, backoff_base_seconds=10, backoff_cap_seconds=25)
    assert (await worker.run_once()).retried == 1
    (row,) = await rows(world)
    assert row.status == "pending" and row.attempts == 1 and row.last_error == "unavailable"
    assert row.next_attempt_at == clock.at + timedelta(seconds=10)
    assert (await worker.run_once()).claimed == 0  # not before the backoff: no storm
    clock.advance(seconds=11)
    assert (await worker.run_once()).retried == 1
    (row,) = await rows(world)
    assert row.next_attempt_at == clock.at + timedelta(seconds=20)
    clock.advance(seconds=21)
    assert (await worker.run_once()).delivered == 1
    assert len(set(sender.sent)) == 1 and len(sender.sent) == 3  # same key every time


async def test_backoff_is_capped_and_jittered(world):
    await queue(world)
    clock = Clock()
    sender = CountingSender()
    sender.script = [Unavailable("x")] * 6
    worker = make_worker(world, sender, clock, backoff_base_seconds=10, backoff_cap_seconds=25,
                         random_fraction=lambda: 0.0, max_attempts=10)
    for _ in range(5):
        await worker.run_once()
        (row,) = await rows(world)
        assert timedelta(seconds=5) <= row.next_attempt_at - clock.at <= timedelta(seconds=25)  # jitter: [0.5, 1] * delay
        clock.advance(seconds=30)


async def test_permanent_failure_stops_at_once(world):
    await queue(world)
    sender = CountingSender()
    sender.script = [PermanentDeliveryError("rejected_by_receiver")]
    stats = await make_worker(world, sender, Clock()).run_once()
    assert stats.dead == 1
    (row,) = await rows(world)
    assert (row.status, row.last_error, row.attempts) == ("dead", "rejected_by_receiver", 1)
    clock = Clock(); clock.advance(hours=5)
    await make_worker(world, sender, clock).run_once()
    assert len(sender.sent) == 1
    history = [h for h in await table_rows(world.db, AlertHistory) if h.kind == "notification"]
    assert history[0].detail["status"] == "dead"


async def test_dead_letter_after_bounded_attempts(world):
    await queue(world)
    clock = Clock()
    sender = CountingSender()
    sender.script = [Unavailable("x")] * 10
    worker = make_worker(world, sender, clock, max_attempts=3, backoff_base_seconds=1)
    for _ in range(6):
        await worker.run_once()
        clock.advance(minutes=20)
    (row,) = await rows(world)
    assert (row.status, row.attempts, row.last_error) == ("dead", 3, "attempts_exhausted")
    assert len(sender.sent) == 3


async def test_unexpected_sender_exception_is_permanent_and_not_echoed(world):
    await queue(world)
    sender = CountingSender()
    sender.script = [RuntimeError("secret-url https://x?token=abc")]
    await make_worker(world, sender, Clock()).run_once()
    (row,) = await rows(world)
    assert row.status == "dead" and row.last_error == "sender_error"


async def test_deleted_destination_and_unreadable_secret_are_dead_letters(world):
    dest, rule = await queue(world, 2)
    sender = CountingSender()
    async with world.client() as client:
        assert (await client.delete(f"/v1/destinations/{dest['id']}", headers=world.admin.headers)).status_code == 204
    await make_worker(world, sender, Clock()).run_once()
    assert {r.last_error for r in await rows(world)} == {"destination_deleted"} and sender.sent == []

    dest2, _ = await queue(world)
    async with world.db.transaction() as session:
        d = await session.get(AlertDestination, __import__("uuid").UUID(dest2["id"]))
        d.secret_enc = box().encrypt(uuid4(), "swapped")  # ciphertext of another destination
    await make_worker(world, sender, Clock()).run_once()
    assert "secret_unreadable" in {r.last_error for r in await rows(world)} and sender.sent == []


async def test_slow_send_hits_the_deadline_and_is_retried(world):
    await queue(world)
    sender = CountingSender()
    sender.delay = 5
    worker = make_worker(world, sender, Clock(), lease_seconds=0.5)
    stats = await asyncio.wait_for(worker.run_once(), 5)
    assert stats.retried == 1
    assert (await rows(world))[0].last_error == "timeout"


async def test_two_workers_on_one_database_deliver_every_row_exactly_once(world, settings):
    await queue(world, 40)
    sender = CountingSender()
    sender.delay = 0.005
    db2 = Database(settings.database_url)
    try:
        w1 = make_worker(world, sender, batch_size=7, worker_id="a")
        w2 = make_worker(world, sender, db=db2, batch_size=7, worker_id="b")
        for _ in range(8):
            await asyncio.gather(w1.run_once(), w2.run_once(), w1.run_once(), w2.run_once())
            if all(r.status == "delivered" for r in await rows(world)):
                break
    finally:
        await db2.close()
    assert Counter(sender.sent).most_common(1)[0][1] == 1, "a row was delivered twice"
    assert len(sender.sent) == 40 and all(r.status == "delivered" for r in await rows(world))


async def test_crash_after_send_before_ack_redelivers_with_the_same_key(world):
    """At-least-once: the outcome could not be saved, the lease expires, the row goes out again."""
    await queue(world)
    clock = Clock()
    sender = CountingSender()
    worker = make_worker(world, sender, clock, lease_seconds=30)
    real = worker._finish

    async def fail(*a, **k):
        raise Unavailable("db went away after the send")

    worker._finish = fail
    await worker.run_once()
    (row,) = await rows(world)
    assert row.status == "pending" and row.lease_token is not None
    assert (await worker.run_once()).claimed == 0  # leased: nobody else sends meanwhile
    worker._finish = real
    clock.advance(seconds=31)
    assert (await worker.run_once()).delivered == 1
    assert len(sender.sent) == 2 and len(set(sender.sent)) == 1


async def test_stale_lease_holder_cannot_overwrite_the_new_owners_result(world):
    await queue(world)
    clock = Clock()
    slow, fast = CountingSender(), CountingSender()
    a = make_worker(world, slow, clock, lease_seconds=30, worker_id="a")
    claimed = await a._claim(type(a).__mro__[0] and __import__("logsphere.notifications.worker", fromlist=["WorkerStats"]).WorkerStats())
    assert len(claimed) == 1
    clock.advance(seconds=31)
    assert (await make_worker(world, fast, clock).run_once()).delivered == 1
    stats = __import__("logsphere.notifications.worker", fromlist=["WorkerStats"]).WorkerStats()
    await a._finish(claimed[0], "retry", "unavailable", stats)  # the old holder wakes up
    assert stats.lost_leases == 1
    (row,) = await rows(world)
    assert row.status == "delivered" and row.last_error is None


async def test_crash_loop_on_one_row_is_bounded(world):
    await queue(world)
    clock = Clock()
    worker = make_worker(world, CountingSender(), clock, lease_seconds=10, max_attempts=3)
    from logsphere.notifications.worker import WorkerStats

    for _ in range(3):  # claimed, then the process dies every time
        assert len(await worker._claim(WorkerStats())) == 1
        clock.advance(seconds=11)
    stats = WorkerStats()
    assert await worker._claim(stats) == [] and stats.dead == 1
    (row,) = await rows(world)
    assert (row.status, row.last_error) == ("dead", "attempts_exhausted")


async def test_database_outage_does_not_kill_the_loop_or_lose_rows(world):
    await queue(world)
    sender = CountingSender()
    worker = make_worker(world, sender, poll_seconds=0.05)
    real = world.db.transaction

    def broken():
        raise Unavailable("down")

    world.db.transaction = broken
    with pytest.raises(Unavailable):
        await worker.run_once()
    stop = asyncio.Event()
    task = asyncio.create_task(worker.run_forever(stop))
    await asyncio.sleep(0.3)
    assert not task.done()
    world.db.transaction = real
    for _ in range(100):
        if sender.sent:
            break
        await asyncio.sleep(0.1)
    stop.set()
    await asyncio.wait_for(task, 5)
    assert len(sender.sent) == 1 and (await rows(world))[0].status == "delivered"


async def test_unique_idempotency_key_blocks_duplicate_rows(world):
    from sqlalchemy.exc import IntegrityError

    from logsphere.contracts.errors import Conflict

    await queue(world)
    (row,) = await rows(world)
    with pytest.raises(Conflict):
        async with world.db.transaction() as session:
            session.add(NotificationOutbox(
                idempotency_key=row.idempotency_key, tenant_id=row.tenant_id, project_id=row.project_id,
                alert_id=row.alert_id, destination_id=row.destination_id, destination_type="webhook",
                transition="FIRING", subject="s", body="b", payload_json={}, status="pending",
                attempts=0, next_attempt_at=now(), created_at=now(),
            ))


# ----------------------------------------------------------------- email + routing


class FakeTransport:
    def __init__(self) -> None:
        self.sent = []
        self.error = None

    async def send(self, recipients, subject, body):
        if self.error:
            raise self.error
        self.sent.append((recipients, subject, body))


async def test_email_sender_maps_errors_and_sanitizes_subject():
    from tests.notifications.test_webhook import notification

    transport = FakeTransport()
    sender = EmailSender(transport)
    n = notification(destination_type="email", subject="line1\r\nBcc: evil@x.com")
    await sender.send(n, {"to": ["a@example.com"]})
    recipients, subject, _ = transport.sent[0]
    assert recipients == ["a@example.com"] and "\n" not in subject and "\r" not in subject
    transport.error = Unavailable("smtp down")
    with pytest.raises(Unavailable):
        await sender.send(n, {"to": ["a@example.com"]})
    transport.error = MailError("bad")
    with pytest.raises(PermanentDeliveryError):
        await sender.send(n, {"to": ["a@example.com"]})
    with pytest.raises(PermanentDeliveryError):
        await sender.send(n, {})


async def test_composite_routes_by_type_and_never_leaks_unexpected_errors():
    from tests.notifications.test_webhook import notification

    good, bad = CountingSender(), CountingSender()
    bad.script = [ValueError("contains https://secret?token=1")]
    composite = CompositeSender(email=good, webhook=bad)
    await composite.send(notification(destination_type="email"), {})
    assert len(good.sent) == 1 and bad.sent == []
    with pytest.raises(PermanentDeliveryError) as exc:
        await composite.send(notification(), {})
    assert exc.value.category == "sender_error" and "secret" not in str(exc.value)
    with pytest.raises(PermanentDeliveryError):
        await composite.send(notification(destination_type="sms"), {})


async def test_email_end_to_end_through_the_worker(world):
    await queue(world, kind="email")
    transport = FakeTransport()
    sender = CompositeSender(email=EmailSender(transport))
    await make_worker(world, sender, Clock()).run_once()
    assert (await rows(world))[0].status == "delivered" and transport.sent[0][0] == ["ops@example.com"]


# ----------------------------------------------------------------------- secrets


def test_secret_box_roundtrip_binding_and_tamper():
    from logsphere.alerting.secrets import SecretUnreadable

    a, b = uuid4(), uuid4()
    token = box().encrypt(a, "top secret value")
    assert "top secret" not in token and box().decrypt(a, token) == "top secret value"
    assert box().encrypt(a, "top secret value") != token  # random IV
    with pytest.raises(SecretUnreadable):
        box().decrypt(b, token)
    with pytest.raises(SecretUnreadable):
        SecretBox("another-key-another-key-another-key-123").decrypt(a, token)
    with pytest.raises(SecretUnreadable):
        box().decrypt(a, token[:-4] + "AAAA")
    with pytest.raises(SecretUnreadable):
        box().decrypt(a, "garbage")
    with pytest.raises(ValueError):
        SecretBox("short")
