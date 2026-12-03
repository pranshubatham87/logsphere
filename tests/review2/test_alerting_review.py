"""Round 2 review of alerting: every test here FAILS today and states a guarantee that should hold."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from logsphere.alerting.engine import StateView, decide
from logsphere.alerting.secrets import SecretBox
from logsphere.alerting.tables import (
    AlertDestination,
    AlertHistory,
    AlertRule,
    AlertState,
    NotificationOutbox,
)
from logsphere.contracts.errors import Unavailable
from logsphere.contracts.models import ProjectStatus
from logsphere.control_plane.deletion import DeletionWorker
from logsphere.control_plane.providers import SqlProjectDirectory
from logsphere.control_plane.tables import Organization, Project
from logsphere.notifications.worker import NotificationWorker
from tests.alerting.support import SECRET, table_rows


def _view(outcome) -> StateView:
    return StateView(
        outcome.state, outcome.since, outcome.pending_since, outcome.incident_id,
        outcome.incident_notified, outcome.last_fire_notified_at,
    )


def test_incident_suppressed_by_cooldown_is_announced_when_the_cooldown_ends():
    """A flap inside the cooldown must not silence a rule that then stays broken for hours."""
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    normal = StateView("NORMAL", t0, None, None, False, None)
    first = decide(normal, breach=True, now=t0, for_seconds=0, cooldown_seconds=300, new_incident_id="i1")
    assert first.notify == "FIRING"
    resolved = decide(_view(first), breach=False, now=t0 + timedelta(seconds=60), for_seconds=0,
                      cooldown_seconds=300, new_incident_id="x")
    again = decide(_view(resolved), breach=True, now=t0 + timedelta(seconds=120), for_seconds=0,
                   cooldown_seconds=300, new_incident_id="i2")
    assert again.suppressed and again.state == "FIRING"
    # Ten hours later the rule is still firing and nobody has been told about incident i2.
    later = decide(_view(again), breach=True, now=t0 + timedelta(hours=10), for_seconds=0,
                   cooldown_seconds=300, new_incident_id="x")
    assert later.notify == "FIRING"


# ------------------------------------------------------------------ project deletion


async def seed_alerting(world, *, with_outbox: bool = True):
    box = SecretBox(SECRET)
    now = datetime.now(UTC)
    destination_id, rule_id = uuid4(), uuid4()
    async with world.db.transaction() as session:
        session.add(
            AlertDestination(
                id=destination_id, tenant_id=world.tenant, project_id=world.project, type="webhook",
                name="hook", config_json={"url": "https://hooks.example.org/x"},
                secret_enc=box.encrypt(destination_id, "s" * 20), created_at=now,
            )
        )
        session.add(
            AlertRule(
                id=rule_id, tenant_id=world.tenant, project_id=world.project, name="r", kind="threshold",
                enabled=True, window_seconds=300,
                condition_json={"field": "level", "operator": "equals", "value": "ERROR"},
                threshold_operator="greater_than", threshold_value=1.0, severity="critical",
                cooldown_seconds=0, for_seconds=0, destination_ids=[str(destination_id)], version=1,
                armed_at=now, created_at=now, updated_at=now,
            )
        )
        await session.flush()
        session.add(AlertState(rule_id=rule_id, state="FIRING", since=now, next_eval_at=now))
        if with_outbox:
            session.add(
                NotificationOutbox(
                    idempotency_key=f"{rule_id}:inc:FIRING:{destination_id}", tenant_id=world.tenant,
                    project_id=world.project, alert_id=rule_id, destination_id=destination_id,
                    destination_type="webhook", transition="FIRING", subject="s", body="b",
                    payload_json={"state": "FIRING"}, status="pending", attempts=0,
                    next_attempt_at=now - timedelta(seconds=1), created_at=now,
                )
            )
    return destination_id, rule_id


class _Store:
    async def delete_project(self, tenant_id, project_id):
        return 0


async def test_deleting_a_project_removes_its_destinations_secrets_history_and_outbox(world):
    await seed_alerting(world)
    past = datetime.now(UTC) - timedelta(hours=2)
    async with world.db.transaction() as session:
        row = await session.get(Project, world.project)
        row.status = ProjectStatus.PENDING_DELETION.value
        row.deletion_requested_at = past
    assert await DeletionWorker(world.db, _Store(), grace_seconds=0).run_once() == 1
    leftovers = {
        model.__tablename__: len(await table_rows(world.db, model))
        for model in (AlertDestination, AlertRule, NotificationOutbox, AlertHistory)
    }
    # Webhook urls, Fernet-sealed secrets, recipient addresses and rule names of a deleted
    # project must go with it (customer deletion promise), not live on forever.
    assert leftovers == {name: 0 for name in leftovers}, leftovers


async def test_pending_notifications_of_a_deleted_project_are_not_delivered(world):
    await seed_alerting(world)
    async with world.db.transaction() as session:
        (await session.get(Project, world.project)).status = ProjectStatus.DELETED.value
    worker = NotificationWorker(world.db, world.sender, SecretBox(SECRET))
    await worker.run_once()
    assert world.sender.calls == []  # a deleted project's webhook must not be called any more


# ------------------------------------------------------------------ outage handling


async def test_a_notification_survives_a_receiver_outage_longer_than_ten_minutes(world):
    """Alerts are most needed during incidents. 8 attempts with a 5s base and a 15 min cap are
    used up in about ten minutes, then the row is dead for good although the receiver recovers."""
    await seed_alerting(world)
    clock = {"now": datetime.now(UTC)}
    worker = NotificationWorker(
        world.db, world.sender, SecretBox(SECRET), clock=lambda: clock["now"],
        random_fraction=lambda: 1.0,
    )
    world.sender.error = Unavailable("smtp down")
    for _ in range(45):  # 45 minutes of outage, one cycle per simulated minute
        await worker.run_once()
        clock["now"] += timedelta(minutes=1)
    world.sender.error = None
    for _ in range(40):
        await worker.run_once()
        clock["now"] += timedelta(minutes=1)
    rows = await table_rows(world.db, NotificationOutbox)
    assert [r.status for r in rows] == ["delivered"], [(r.status, r.last_error) for r in rows]


# ------------------------------------------------------------------ abuse of email destinations


async def test_test_button_cannot_be_used_to_mail_many_third_parties_at_once(world):
    """Recipients are never verified. An admin makes 20 destinations x 10 addresses and fires
    the per-destination limited test endpoint on all of them: 200 mails in about a second."""
    async with world.client() as http:
        ids = []
        for n in range(20):
            created = await http.post(
                f"/v1/projects/{world.project}/destinations", headers=world.admin.headers,
                json={"type": "email", "name": f"d{n}",
                      "config": {"to": [f"victim{n}x{i}@mail-victim.org" for i in range(10)]}},
            )
            assert created.status_code == 201, created.text
            ids.append(created.json()["id"])
        for destination_id in ids:
            await http.post(f"/v1/destinations/{destination_id}/test", headers=world.admin.headers)
    recipients = sum(len(config["to"]) for _n, config in world.sender.calls)
    assert recipients <= 20, f"{recipients} third party recipients mailed within one second"


# ------------------------------------------------------------------ information exposure


async def test_viewer_cannot_read_path_tokens_of_webhook_urls(world):
    """Only the query string is stripped. Slack, Teams and Discord keep the credential in the path."""
    url = "https://hooks.example.org/services/T000/B000/SUPERSECRETPATHTOKEN"
    async with world.client() as http:
        created = await http.post(
            f"/v1/projects/{world.project}/destinations", headers=world.admin.headers,
            json={"type": "webhook", "name": "slack", "config": {"url": url, "secret": "s" * 20}},
        )
        assert created.status_code == 201, created.text
        listing = await http.get(f"/v1/projects/{world.project}/destinations", headers=world.viewer.headers)
    assert "SUPERSECRETPATHTOKEN" not in listing.text


# ------------------------------------------------------------------ directory seam


async def test_directory_does_not_report_a_suspended_organization_as_active(world):
    """The key verifier and the authorizer refuse inactive organizations; the directory used by the
    alert evaluator and the processing worker does not look at the organization at all."""
    async with world.db.transaction() as session:
        (await session.get(Organization, world.tenant)).status = "suspended"
    state = await SqlProjectDirectory(world.db).get_project_state(world.tenant, world.project)
    assert state is None or state.status is not ProjectStatus.ACTIVE
