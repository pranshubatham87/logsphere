import asyncio
import os
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateIndex, CreateTable

from logsphere.contracts.errors import Conflict
from logsphere.control_plane.db import Database
from logsphere.control_plane.tables import Base, Organization, User


async def test_create_schema_is_safe_to_repeat_and_to_race(settings):
    databases = [Database(settings.database_url) for _ in range(3)]
    try:
        await asyncio.gather(*(db.create_schema() for db in databases))
        await databases[0].create_schema()
        async with databases[1].read() as session:
            mode = (await (await session.connection()).exec_driver_sql("PRAGMA journal_mode")).scalar()
        assert mode == "wal"
    finally:
        for db in databases:
            await db.close()


def user(email: str) -> User:
    from datetime import UTC, datetime

    return User(id=uuid4(), email=email, password_hash="h", created_at=datetime.now(UTC))


async def test_transactions_roll_back_and_translate_errors(h):
    with pytest.raises(RuntimeError):
        async with h.db.transaction() as session:
            session.add(user("a@example.com"))
            await session.flush()
            raise RuntimeError("crash before commit")
    async with h.db.transaction() as session:
        session.add(user("b@example.com"))
    with pytest.raises(Conflict):
        async with h.db.transaction() as session:
            session.add(user("b@example.com"))
    async with h.db.read() as session:
        assert (await session.scalars(select(User.email))).all() == ["b@example.com"]
        stored = await session.scalar(select(User.created_at))
    assert stored.utcoffset().total_seconds() == 0


async def test_foreign_keys_are_enforced(h):
    from logsphere.control_plane.tables import Project

    with pytest.raises(Conflict):
        async with h.db.transaction() as session:
            session.add(
                Project(
                    id=uuid4(), organization_id=uuid4(), name="n", status="active",
                    retention_days=1, created_at=h.clock(), attempts=0,
                )
            )
    async with h.db.read() as session:
        assert (await session.scalars(select(Organization))).all() == []


async def test_cancelled_writers_release_the_lock(h):
    entered = asyncio.Event()

    async def stuck():
        async with h.db.transaction() as session:
            session.add(user("stuck@example.com"))
            await session.flush()
            entered.set()
            await asyncio.Event().wait()

    task = asyncio.create_task(stuck())
    await entered.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    async with h.db.transaction() as session:
        session.add(user("next@example.com"))
    async with h.db.read() as session:
        assert (await session.scalars(select(User.email))).all() == ["next@example.com"]


def test_schema_compiles_for_postgresql():
    dialect = postgresql.dialect()
    statements = []
    for table in Base.metadata.sorted_tables:
        statements.append(str(CreateTable(table).compile(dialect=dialect)))
        statements += [str(CreateIndex(i).compile(dialect=dialect)) for i in table.indexes]
    ddl = "\n".join(statements)
    assert "TIMESTAMP WITH TIME ZONE" in ddl and "BIGSERIAL" in ddl and "UUID" in ddl
    assert "uq_field_mappings_project_id_version" in ddl


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("LOGSPHERE_TEST_POSTGRES_URL"),
    reason="set LOGSPHERE_TEST_POSTGRES_URL (a disposable database) to run",
)
async def test_postgresql_concurrency_guarantees(settings, clock, mailer):
    """Last owner, mapping versions and refresh rotation under READ COMMITTED."""
    import httpx

    from logsphere.control_plane.context import ControlOptions
    from logsphere.control_plane.main import create_app

    url = os.environ["LOGSPHERE_TEST_POSTGRES_URL"]
    options = ControlOptions(argon2_time_cost=1, argon2_memory_cost=1024, argon2_parallelism=1)
    databases = [Database(url), Database(url)]
    apps = []
    try:
        async with databases[0].engine.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)
        await asyncio.gather(*(db.create_schema() for db in databases))
        apps = [
            create_app(settings, database=db, mailer=mailer, options=options) for db in databases
        ]
        clients = [
            httpx.AsyncClient(transport=httpx.ASGITransport(app=a), base_url="http://test")
            for a in apps
        ]
        people = []
        for email in ("a@example.com", "b@example.com"):
            body = {"email": email, "password": "correct horse battery"}
            await clients[0].post("/v1/auth/register", json=body)
            tokens = (await clients[0].post("/v1/auth/login", json=body)).json()
            auth = {"Authorization": f"Bearer {tokens['access_token']}"}
            me = (await clients[0].get("/v1/users/me", headers=auth)).json()
            people.append((me["id"], auth, tokens["refresh_token"]))
        (a_id, a, a_refresh), (b_id, b, _) = people
        org = (await clients[0].post("/v1/organizations", headers=a, json={"name": "o"})).json()["id"]
        await clients[0].post(
            f"/v1/organizations/{org}/invitations", headers=a,
            json={"email": "b@example.com", "role": "owner"},
        )
        await clients[0].post(
            "/v1/invitations/accept", headers=b,
            json={"token": mailer.invitation_for("b@example.com")},
        )
        project = (
            await clients[0].post(
                "/v1/projects", headers=a, json={"organization_id": org, "name": "p"}
            )
        ).json()["id"]
        mappings = await asyncio.gather(
            *(
                c.post(f"/v1/projects/{project}/field-mappings", headers=a, json={})
                for c in clients
                for _ in range(10)
            )
        )
        assert sorted(r.json()["version"] for r in mappings) == list(range(1, 21))
        demotions = await asyncio.gather(
            clients[0].patch(
                f"/v1/organizations/{org}/members/{b_id}", headers=a, json={"role": "admin"}
            ),
            clients[1].patch(
                f"/v1/organizations/{org}/members/{a_id}", headers=b, json={"role": "admin"}
            ),
        )
        assert sorted(r.status_code for r in demotions) == [200, 403]
        refreshes = await asyncio.gather(
            *(
                c.post("/v1/auth/refresh", json={"refresh_token": a_refresh})
                for c in clients
                for _ in range(4)
            )
        )
        assert sorted(r.status_code for r in refreshes) == [200] + [401] * 7
        for client in clients:
            await client.aclose()
    finally:
        for app in apps:
            app.state.control_plane.passwords.close()
        for db in databases:
            await db.close()
