import asyncio
from collections import Counter
from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import select

from logsphere.contracts.errors import Forbidden, PermanentStorageError, StorageUnavailable
from logsphere.contracts.models import ProjectStatus
from logsphere.control_plane.db import Database
from logsphere.control_plane.deletion import DeletionWorker
from logsphere.control_plane.main import create_app
from logsphere.control_plane.providers import SqlKeyVerifier, SqlProjectDirectory
from logsphere.control_plane.tables import AuditEvent, Project, SavedQuery


class FakeStore:
    """Only the part of LogStore that deletion uses."""

    def __init__(self) -> None:
        self.rows: Counter = Counter()
        self.calls: list[tuple[UUID, UUID]] = []
        self.failures: dict[UUID, list[Exception]] = {}
        self.gate: asyncio.Event | None = None
        self.entered = asyncio.Event()
        self.after_purge = None

    async def delete_project(self, tenant_id: UUID, project_id: UUID) -> int:
        self.calls.append((tenant_id, project_id))
        self.entered.set()
        if self.gate is not None:
            await self.gate.wait()
        await asyncio.sleep(0)
        if self.failures.get(project_id):
            raise self.failures[project_id].pop(0)
        removed = self.rows.pop((tenant_id, project_id), 0)
        if self.after_purge:
            self.after_purge(tenant_id, project_id)
        return removed


async def setup(h, store: FakeStore, rows=5):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    project = await h.project(owner, org)
    store.rows[(UUID(org), UUID(project))] = rows
    return owner, UUID(org), UUID(project)


def worker(h, store, grace=3600.0, **kwargs) -> DeletionWorker:
    return DeletionWorker(h.db, store, grace_seconds=grace, clock=h.clock, **kwargs)


async def row(h, project) -> Project:
    async with h.db.read() as session:
        return await session.get(Project, project)


async def deleted_audits(h, project) -> list[AuditEvent]:
    async with h.db.read() as session:
        return list(
            await session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "project.deleted", AuditEvent.project_id == project
                )
            )
        )


async def test_delete_blocks_ingestion_at_once_and_purges_after_the_grace_period(
    make_harness, settings, clock
):
    store = FakeStore()
    h = await make_harness()
    owner, org, project = await setup(h, store)
    key = (await h.api_key(owner, str(project)))["key"]
    await h.call(
        owner, "POST", "/v1/queries", 201,
        json={"project_id": str(project), "name": "q", "query": {"search_text": "customer"}},
    )
    keep = await h.project(owner, str(org), "keep")
    store.rows[(org, UUID(keep))] = 7

    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    assert store.calls == []  # the request itself deletes nothing
    with pytest.raises(Forbidden):
        await SqlKeyVerifier(h.db, settings).verify(key)

    deletion = worker(h, store)
    assert await deletion.run_once() == 0
    clock.advance(seconds=3500)
    assert await deletion.run_once() == 0 and store.calls == []
    clock.advance(seconds=101)
    assert await deletion.run_once() == 1
    assert set(store.calls) == {(org, project)}
    assert store.rows == {(org, UUID(keep)): 7}
    assert (await row(h, project)).status == ProjectStatus.DELETED
    state = await SqlProjectDirectory(h.db).get_project_state(org, project)
    assert state.status is ProjectStatus.DELETED
    with pytest.raises(Forbidden):
        await SqlKeyVerifier(h.db, settings).verify(key)
    [audit] = await deleted_audits(h, project)
    assert audit.organization_id == org and audit.actor_id is None
    assert audit.details == {"rows_removed": 5}
    async with h.db.read() as session:
        assert (await session.scalars(select(SavedQuery))).all() == []

    owner = await h.login(owner.email)
    await h.call(owner, "GET", f"/v1/projects/{project}", 404)
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 404)
    listed = await h.call(owner, "GET", "/v1/projects", 200)
    assert [p["id"] for p in listed["data"]] == [keep]
    assert "project.deleted" in await h.audit_actions(owner, str(org))


async def test_repeated_runs_are_idempotent_and_sweep_once(h, clock):
    store = FakeStore()
    owner, org, project = await setup(h, store)
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    deletion = worker(h, store, grace=10)
    clock.advance(seconds=11)
    assert await deletion.run_once() == 1
    calls = len(store.calls)
    assert await deletion.run_once() == 0
    assert len(store.calls) == calls  # the sweep waits another grace period
    clock.advance(seconds=11)
    assert await deletion.run_once() == 0
    assert (await row(h, project)).swept_at is not None
    swept_calls = len(store.calls)
    assert swept_calls > calls
    clock.advance(days=1)
    assert await deletion.run_once() == 0
    assert len(store.calls) == swept_calls
    assert len(await deleted_audits(h, project)) == 1


async def test_two_workers_delete_a_project_once(make_harness, clock):
    one, two = await make_harness(), await make_harness()
    store = FakeStore()
    owner, org, project = await setup(one, store)
    await one.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    clock.advance(seconds=2)
    results = await asyncio.gather(
        *(worker(h, store, grace=1).run_once() for h in (one, two, one, two))
    )
    assert sorted(results) == [0, 0, 0, 1]
    assert len(store.calls) == 2  # one claim: purge and confirmation
    assert len(await deleted_audits(one, project)) == 1


async def test_an_active_claim_keeps_other_workers_away(make_harness, clock):
    one, two = await make_harness(), await make_harness()
    store = FakeStore()
    owner, org, project = await setup(one, store)
    await one.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    store.gate = asyncio.Event()
    running = asyncio.create_task(worker(one, store, grace=0).run_once())
    await store.entered.wait()
    other = FakeStore()
    assert await worker(two, other, grace=0).run_once() == 0
    assert other.calls == []
    assert (await row(two, project)).status == ProjectStatus.PENDING_DELETION
    store.gate.set()
    assert await running == 1


async def test_a_worker_that_lost_its_claim_records_nothing(make_harness, clock):
    one, two = await make_harness(), await make_harness()
    slow, fast = FakeStore(), FakeStore()
    owner, org, project = await setup(one, slow)
    await one.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    slow.gate = asyncio.Event()
    stalled = asyncio.create_task(worker(one, slow, grace=0).run_once())
    await slow.entered.wait()
    clock.advance(hours=1)  # longer than the claim
    assert await worker(two, fast, grace=0).run_once() == 1
    slow.gate.set()
    assert await stalled == 0
    assert len(await deleted_audits(one, project)) == 1


async def test_crash_during_deletion_is_recovered_after_a_restart(make_harness, settings, clock):
    first = await make_harness()
    store = FakeStore()
    owner, org, project = await setup(first, store)
    await first.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    store.gate = asyncio.Event()
    task = asyncio.create_task(worker(first, store, grace=0).run_once())
    await store.entered.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await first.db.close()

    db = Database(settings.database_url)
    try:
        store.gate = None
        restarted = DeletionWorker(db, store, grace_seconds=0, clock=clock)
        assert await restarted.run_once() == 0  # the dead worker's claim is still live
        clock.advance(hours=1)
        assert await restarted.run_once() == 1
        assert store.rows == {}
    finally:
        await db.close()


@pytest.mark.parametrize(
    "error", [StorageUnavailable("down"), PermanentStorageError("no"), RuntimeError("bug")]
)
async def test_failures_are_retried_with_backoff(h, clock, error):
    store = FakeStore()
    owner, org, project = await setup(h, store)
    store.failures[project] = [error, error]
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    deletion = worker(h, store, grace=0, retry_base_seconds=10)
    assert await deletion.run_once() == 0
    assert (await row(h, project)).status == ProjectStatus.PENDING_DELETION
    assert await deletion.run_once() == 0 and len(store.calls) == 1  # backing off
    clock.advance(seconds=11)
    assert await deletion.run_once() == 0 and len(store.calls) == 2
    clock.advance(seconds=11)
    assert await deletion.run_once() == 0 and len(store.calls) == 2  # the delay doubled
    assert await deleted_audits(h, project) == []
    clock.advance(seconds=10)
    assert await deletion.run_once() == 1
    assert store.rows == {} and len(await deleted_audits(h, project)) == 1


async def test_a_hanging_store_times_out(h, clock):
    store = FakeStore()
    owner, org, project = await setup(h, store)
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    store.gate = asyncio.Event()
    deletion = worker(h, store, grace=0, delete_timeout_seconds=0.05)
    assert await deletion.run_once() == 0
    saved = await row(h, project)
    assert saved.claim_token is None and saved.next_attempt_at > clock()
    store.gate = None
    clock.advance(minutes=1)
    assert await deletion.run_once() == 1


async def test_a_failing_project_does_not_starve_others(h, clock):
    store = FakeStore()
    owner, org, broken = await setup(h, store)
    healthy = UUID(await h.project(owner, str(org), "second"))
    store.failures[broken] = [StorageUnavailable("down")] * 100
    for project in (broken, healthy):
        await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    deletion = worker(h, store, grace=0, batch_size=1)
    results = [await deletion.run_once() for _ in range(2)]
    assert results == [0, 1]
    assert (await row(h, healthy)).status == ProjectStatus.DELETED


async def test_data_still_arriving_delays_completion(h, clock):
    store = FakeStore()
    owner, org, project = await setup(h, store)
    late = [3]

    def write_late(tenant, pid):
        if late:
            store.rows[(tenant, pid)] = late.pop()

    store.after_purge = write_late
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    deletion = worker(h, store, grace=0, retry_base_seconds=5)
    assert await deletion.run_once() == 0  # the confirmation pass found new rows
    assert (await row(h, project)).status == ProjectStatus.PENDING_DELETION
    clock.advance(seconds=6)
    assert await deletion.run_once() == 1
    assert store.rows == {}


async def test_writes_after_completion_are_swept(h, clock):
    store = FakeStore()
    owner, org, project = await setup(h, store)
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    deletion = worker(h, store, grace=10)
    clock.advance(seconds=11)
    assert await deletion.run_once() == 1
    store.rows[(org, project)] = 2  # a very late processor write
    store.failures[project] = [StorageUnavailable("down")]
    clock.advance(seconds=11)
    await deletion.run_once()
    assert store.rows[(org, project)] == 2
    clock.advance(seconds=11)
    await deletion.run_once()
    assert store.rows == {}
    assert (await row(h, project)).swept_at is None  # it found data, so it checks again
    clock.advance(seconds=11)
    await deletion.run_once()
    assert (await row(h, project)).swept_at is not None


async def test_invalid_settings_are_refused(h):
    for kwargs in ({"grace": -1}, {"batch_size": 0}, {"delete_timeout_seconds": 0}):
        with pytest.raises(ValueError):
            worker(h, FakeStore(), **kwargs)


async def test_app_lifespan_creates_the_schema_and_runs_the_worker(settings, mailer):
    import httpx

    from logsphere.control_plane.context import ControlOptions

    store = FakeStore()
    done = asyncio.Event()
    store.after_purge = lambda *_: done.set()
    options = ControlOptions(
        argon2_time_cost=1,
        argon2_memory_cost=1024,
        argon2_parallelism=1,
        deletion_grace_seconds=0,
        deletion_poll_seconds=0.02,
    )
    app = create_app(settings, log_store=store, mailer=mailer, options=options)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            assert (await client.get("/health/ready")).status_code == 200
            credentials = {"email": "o@example.com", "password": "correct horse battery"}
            await client.post("/v1/auth/register", json=credentials)
            tokens = (await client.post("/v1/auth/login", json=credentials)).json()
            auth = {"Authorization": f"Bearer {tokens['access_token']}"}
            org = (await client.post("/v1/organizations", headers=auth, json={"name": "o"})).json()
            project = (
                await client.post(
                    "/v1/projects", headers=auth,
                    json={"organization_id": org["id"], "name": "p"},
                )
            ).json()
            await client.delete(f"/v1/projects/{project['id']}", headers=auth)
            await asyncio.wait_for(done.wait(), 10)
            async with asyncio.timeout(10):
                while (
                    await client.get(f"/v1/projects/{project['id']}", headers=auth)
                ).status_code != 404:
                    await asyncio.sleep(0.02)


# ---- other components' rows go with the project ------------------------------------------


async def seed_component_rows(h, org: UUID, project: UUID, tag: str, rules=2, history=5):
    from datetime import UTC, datetime
    from uuid import uuid4

    from logsphere.alerting.tables import (
        AlertDestination, AlertHistory, AlertRule, AlertState, NotificationOutbox,
    )
    from logsphere.usage.tables import UsageBatch, UsageHourly

    now = datetime.now(UTC)
    async with h.db.transaction() as session:
        destination = AlertDestination(
            id=uuid4(), tenant_id=org, project_id=project, type="webhook", name=tag,
            config_json={"to": [f"{tag}@example.com"]}, secret_enc=f"sealed-{tag}", created_at=now,
        )
        session.add(destination)
        for n in range(rules):
            rule = AlertRule(
                id=uuid4(), tenant_id=org, project_id=project, name=f"{tag}{n}", kind="threshold",
                window_seconds=60, condition_json={}, severity="warning", cooldown_seconds=60,
                armed_at=now, created_at=now, updated_at=now,
            )
            session.add(rule)
            await session.flush()
            session.add(AlertState(rule_id=rule.id, since=now, next_eval_at=now))
            for _ in range(history):
                session.add(AlertHistory(rule_id=rule.id, tenant_id=org, project_id=project,
                                         at=now, kind="transition"))
            session.add(NotificationOutbox(
                idempotency_key=f"{tag}-{n}-{uuid4()}", tenant_id=org, project_id=project,
                alert_id=rule.id, destination_id=destination.id, destination_type="webhook",
                transition="FIRING", subject="s", body="b", payload_json={}, next_attempt_at=now,
                created_at=now,
            ))
        for hour in range(3):
            session.add(UsageHourly(
                project_id=project,
                hour_start=now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=hour),
                events=1, bytes=1,
            ))
            session.add(UsageBatch(project_id=project, batch_id=f"{tag}-{hour}", recorded_at=now))


async def component_counts(h, project: UUID) -> dict[str, int]:
    from sqlalchemy import func

    from logsphere.alerting.tables import (
        AlertDestination, AlertHistory, AlertRule, AlertState, NotificationOutbox,
    )
    from logsphere.usage.tables import UsageBatch, UsageHourly

    out = {}
    async with h.db.read() as session:
        for table, column in (
            (AlertRule, AlertRule.project_id), (AlertDestination, AlertDestination.project_id),
            (AlertHistory, AlertHistory.project_id), (NotificationOutbox, NotificationOutbox.project_id),
            (UsageHourly, UsageHourly.project_id), (UsageBatch, UsageBatch.project_id),
        ):
            out[table.__tablename__] = await session.scalar(
                select(func.count()).select_from(table).where(column == project)
            )
        out["alert_state"] = await session.scalar(
            select(func.count()).select_from(AlertState).join(
                AlertRule, AlertRule.id == AlertState.rule_id).where(AlertRule.project_id == project)
        )
    return out


async def test_deletion_removes_alerting_and_usage_rows_of_the_project_only(make_harness, clock):
    store = FakeStore()
    h = await make_harness()
    owner, org, project = await setup(h, store)
    keep = UUID(await h.project(owner, str(org), "keep"))
    await seed_component_rows(h, org, project, "gone")
    await seed_component_rows(h, org, keep, "kept")
    before_kept = await component_counts(h, keep)
    assert all(before_kept.values()) and all((await component_counts(h, project)).values())

    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    deletion = worker(h, store)
    clock.advance(hours=2)
    assert await deletion.run_once() == 1
    assert set((await component_counts(h, project)).values()) == {0}
    assert await component_counts(h, keep) == before_kept


async def test_deletion_of_component_rows_is_bounded_idempotent_and_swept(make_harness, clock):
    from logsphere.control_plane.deletion import delete_project_rows

    store = FakeStore()
    h = await make_harness()
    owner, org, project = await setup(h, store)
    await seed_component_rows(h, org, project, "gone", rules=3, history=7)
    async with h.db.transaction() as session:
        first = await delete_project_rows(session, project, chunk=2)
    assert 0 < first <= 8 * 2  # one chunk of at most 2 rows per table
    assert any((await component_counts(h, project)).values())
    # Two workers at once and repeated runs: nothing breaks, everything ends up gone.
    async def drain():
        total = 0
        while True:
            async with h.db.transaction() as session:
                n = await delete_project_rows(session, project, chunk=2)
            if not n:
                return total
            total += n
    await asyncio.gather(drain(), drain())
    assert set((await component_counts(h, project)).values()) == {0}
    async with h.db.transaction() as session:
        assert await delete_project_rows(session, project) == 0

    # Rows written after the project was deleted (a late worker) are swept later.
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    clock.advance(hours=2)
    deletion = worker(h, store)
    assert await deletion.run_once() == 1
    await seed_component_rows(h, org, project, "late")
    clock.advance(hours=2)
    await deletion.run_once()
    assert set((await component_counts(h, project)).values()) == {0}
