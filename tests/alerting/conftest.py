from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import httpx
import pytest
import pytest_asyncio

from logsphere.alerting.main import create_app
from logsphere.common.config import Settings
from logsphere.contracts.models import Role
from logsphere.control_plane.db import Database
from logsphere.control_plane.providers import SqlProjectDirectory
from logsphere.storage.sqlite import SqliteLogStore
from tests.alerting.support import SECRET, Actor, FakeAuthorizer, make_project


class RecordingSender:
    """A NotificationSender fake. `behaviour` decides what each call does."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.error: Exception | None = None

    async def send(self, notification, config) -> None:
        self.calls.append((notification, dict(config)))
        if self.error is not None:
            raise self.error


@dataclass
class World:
    settings: Settings
    db: Database
    store: SqliteLogStore
    directory: SqlProjectDirectory
    authorizer: FakeAuthorizer
    tenant: object
    project: object
    owner: Actor
    admin: Actor
    member: Actor
    viewer: Actor
    sender: RecordingSender = field(default_factory=RecordingSender)

    @asynccontextmanager
    async def client(self, **overrides):
        app = create_app(
            self.settings,
            authorizer=self.authorizer,
            store=self.store,
            directory=self.directory,
            database=self.db,
            sender=overrides.pop("sender", self.sender),
            **overrides,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://alerts"
        ) as client:
            client.app = app
            yield client


def make_settings(tmp_path, **extra) -> Settings:
    return Settings(
        _env_file=None,
        env="test",
        secret_key=SECRET,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'meta.db'}",
        store_sqlite_path=str(tmp_path / "logs.db"),
        **extra,
    )


@pytest.fixture
def settings(tmp_path) -> Settings:
    return make_settings(tmp_path, alert_max_rules_per_project=3)


@pytest_asyncio.fixture
async def world(settings, tmp_path):
    db = Database(settings.database_url)
    await db.create_schema()
    store = SqliteLogStore(settings.store_sqlite_path)
    tenant, project = await make_project(db)
    authorizer = FakeAuthorizer()
    actors = {
        role: authorizer.add(Actor(f"tok-{role.value}", tenant, project, role)) for role in Role
    }
    w = World(
        settings=settings,
        db=db,
        store=store,
        directory=SqlProjectDirectory(db),
        authorizer=authorizer,
        tenant=tenant,
        project=project,
        owner=actors[Role.OWNER],
        admin=actors[Role.ADMIN],
        member=actors[Role.MEMBER],
        viewer=actors[Role.VIEWER],
    )
    yield w
    await store.close()
    await db.close()
