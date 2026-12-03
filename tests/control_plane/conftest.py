from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from logsphere.common.config import Settings
from logsphere.control_plane.context import ControlOptions, Limit
from logsphere.control_plane.db import Database
from logsphere.control_plane.main import create_app

PASSWORD = "correct horse battery"
_HIGH = Limit(100_000, timedelta(minutes=15))

# Cheap hashing keeps tests fast; high limits are lowered by the tests about limits.
TEST_OPTIONS = ControlOptions(
    argon2_time_cost=1,
    argon2_memory_cost=1024,
    argon2_parallelism=1,
    register_per_client=_HIGH,
    login_per_client=_HIGH,
)


class Clock:
    def __init__(self) -> None:
        self.offset = timedelta()

    def __call__(self) -> datetime:
        return datetime.now(UTC) + self.offset

    def advance(self, **delta) -> None:
        self.offset += timedelta(**delta)


class CapturingMailer:
    def __init__(self) -> None:
        self.resets: list[tuple[str, str]] = []
        self.invitations: list[tuple[str, str, str]] = []
        self.existing: list[str] = []
        self.verifications: list[tuple[str, str]] = []

    async def send_password_reset(self, email: str, token: str) -> None:
        self.resets.append((email, token))

    async def send_invitation(self, email: str, organization_name: str, token: str) -> None:
        self.invitations.append((email, organization_name, token))

    async def send_account_exists(self, email: str) -> None:
        self.existing.append(email)

    async def send_email_verification(self, email: str, token: str) -> None:
        self.verifications.append((email, token))

    def invitation_for(self, email: str) -> str:
        return [token for to, _, token in self.invitations if to == email][-1]


@dataclass
class Account:
    id: str
    email: str
    access: str
    refresh: str

    @property
    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access}"}


class Harness:
    """One application instance with its own Database object."""

    def __init__(self, app, db: Database, mailer: CapturingMailer, clock: Clock) -> None:
        self.app = app
        self.db = db
        self.mailer = mailer
        self.clock = clock
        self.ctx = app.state.control_plane
        self.settings = self.ctx.settings
        self.client = self.client_from("127.0.0.1")
        self._clients = [self.client]

    def client_from(self, address: str) -> httpx.AsyncClient:
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app, client=(address, 5000)),
            base_url="http://test",
        )
        if hasattr(self, "_clients"):
            self._clients.append(client)
        return client

    async def close(self) -> None:
        for client in self._clients:
            await client.aclose()
        self.ctx.passwords.close()
        await self.db.close()

    async def call(self, who: Account | None, method: str, url: str, expect: int, **kwargs):
        headers = kwargs.pop("headers", None) or (who.auth if who else {})
        response = await self.client.request(method, url, headers=headers, **kwargs)
        assert response.status_code == expect, f"{method} {url}: {response.status_code} {response.text}"
        return response.json() if response.content else None

    async def register(self, email: str, password: str = PASSWORD) -> None:
        await self.call(
            None, "POST", "/v1/auth/register", 202, json={"email": email, "password": password}
        )

    async def login(self, email: str, password: str = PASSWORD) -> Account:
        tokens = await self.call(
            None, "POST", "/v1/auth/login", 200, json={"email": email, "password": password}
        )
        account = Account("", email, tokens["access_token"], tokens["refresh_token"])
        account.id = (await self.call(account, "GET", "/v1/users/me", 200))["id"]
        return account

    async def signup(self, email: str) -> Account:
        await self.register(email)
        return await self.login(email)

    async def organization(self, owner: Account, name: str = "Org") -> str:
        body = await self.call(owner, "POST", "/v1/organizations", 201, json={"name": name})
        return body["id"]

    async def join(self, inviter: Account, org: str, email: str, role: str) -> Account:
        account = await self.signup(email)
        await self.invite(inviter, org, email, role)
        await self.call(
            account,
            "POST",
            "/v1/invitations/accept",
            200,
            json={"token": self.mailer.invitation_for(email)},
        )
        return account

    async def invite(self, inviter: Account, org: str, email: str, role: str) -> str:
        body = await self.call(
            inviter,
            "POST",
            f"/v1/organizations/{org}/invitations",
            201,
            json={"email": email, "role": role},
        )
        return body["id"]

    async def project(self, who: Account, org: str, name: str = "Project", **extra) -> str:
        body = await self.call(
            who,
            "POST",
            "/v1/projects",
            201,
            json={"organization_id": org, "name": name, **extra},
        )
        return body["id"]

    async def api_key(self, who: Account, project: str, name: str = "key") -> dict:
        return await self.call(
            who, "POST", f"/v1/projects/{project}/api-keys", 201, json={"name": name}
        )

    async def audit_actions(self, who: Account, org: str) -> list[str]:
        body = await self.call(
            who, "GET", f"/v1/organizations/{org}/audit-events?limit=200", 200
        )
        return [event["action"] for event in reversed(body["data"])]


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        _env_file=None,
        env="test",
        secret_key="s" * 40,
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'meta.db').as_posix()}",
    )


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def mailer() -> CapturingMailer:
    return CapturingMailer()


@pytest.fixture
async def make_harness(settings, clock, mailer):
    """Build instances that share one database file, each with its own Database."""
    created: list[Harness] = []
    lock = asyncio.Lock()

    async def make(**overrides) -> Harness:
        db = Database(settings.database_url)
        async with lock:
            await db.create_schema()
        options = replace(TEST_OPTIONS, **overrides)
        app = create_app(settings, database=db, mailer=mailer, options=options, clock=clock)
        harness = Harness(app, db, mailer, clock)
        created.append(harness)
        return harness

    yield make
    for harness in created:
        await harness.close()


@pytest.fixture
async def h(make_harness) -> Harness:
    return await make_harness()
