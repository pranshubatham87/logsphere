"""Shared helpers: the real components on local SQLite files in a temporary directory.

Nothing here replaces a component. The only substitutes used by the tests are thin
wrappers that inject faults around the real broker and the real log store.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import sqlite3
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import uvicorn

from logsphere import runtime
from logsphere.broker import create_broker
from logsphere.common.config import Settings
from logsphere.contracts.ports import PROCESSING_GROUP
from logsphere.control_plane.db import Database
from logsphere.control_plane.organizations import set_plan
from logsphere.control_plane.providers import SqlMappingProvider, SqlProjectDirectory
from logsphere.processing.worker import ProcessingWorker
from logsphere.storage import create_log_store

PASSWORD = "e2e-Passw0rd-never-log-me"
ROOT = Path(__file__).resolve().parents[2]


def make_settings(tmp_path: Path, **overrides) -> Settings:
    root = tmp_path.as_posix()
    values = {
        "env": "test",
        "secret_key": "e2e-secret-key-" + "k" * 32,
        "database_url": f"sqlite+aiosqlite:///{root}/metadata.db",
        "broker_sqlite_path": f"{root}/broker.db",
        "store_sqlite_path": f"{root}/logs.db",
        **overrides,
    }
    return Settings(_env_file=None, **values)


def now() -> datetime:
    return datetime.now(UTC)


def time_range(before: timedelta = timedelta(hours=1), after: timedelta = timedelta(hours=1)):
    current = now()
    return {"from": (current - before).isoformat(), "to": (current + after).isoformat()}


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def expect(response: httpx.Response, status: int) -> httpx.Response:
    assert response.status_code == status, (
        f"{response.request.method} {response.request.url.path}: "
        f"expected {status}, got {response.status_code}: {response.text[:500]}"
    )
    return response


@dataclass
class Tenant:
    email: str
    token: str
    refresh: str
    user_id: str
    org_id: str
    project_id: str
    key: str
    key_id: str

    @property
    def auth(self) -> dict[str, str]:
        return bearer(self.token)


class Platform:
    def __init__(self, settings: Settings, apps: dict) -> None:
        self.settings = settings
        self.apps = apps
        self.control = _client(apps["control-plane"])
        self.ingestion = _client(apps["ingestion"])
        self.query = _client(apps["query"])
        self._closers: list[Callable[[], Awaitable[None]]] = [
            self.control.aclose,
            self.ingestion.aclose,
            self.query.aclose,
        ]
        self.broker = create_broker(settings)
        self.store = create_log_store(settings)
        self.db = Database(settings.database_url)
        self._closers += [self.broker.close, self.store.close, self.db.close]

    async def close(self) -> None:
        for close in self._closers:
            await close()

    # -- control plane ------------------------------------------------------------

    async def login(self, email: str) -> dict:
        credentials = {"email": email, "password": PASSWORD}
        expect(await self.control.post("/v1/auth/register", json=credentials), 202)
        return expect(await self.control.post("/v1/auth/login", json=credentials), 200).json()

    async def tenant(self, name: str, *, plan: str | None = None) -> Tenant:
        email = f"{name}-{uuid.uuid4().hex[:8]}@example.com"
        tokens = await self.login(email)
        auth = bearer(tokens["access_token"])
        me = expect(await self.control.get("/v1/users/me", headers=auth), 200).json()
        org = expect(
            await self.control.post("/v1/organizations", json={"name": name}, headers=auth), 201
        ).json()
        if plan:
            # The operator action; customers have no route for it.
            await set_plan(
                self.apps["control-plane"].state.control_plane, uuid.UUID(org["id"]), plan
            )
        project = await self.project(auth, org["id"], f"{name}-project")
        key = await self.api_key(auth, project)
        return Tenant(
            email=email,
            token=tokens["access_token"],
            refresh=tokens["refresh_token"],
            user_id=me["id"],
            org_id=org["id"],
            project_id=project,
            key=key["key"],
            key_id=key["id"],
        )

    async def project(self, auth: dict, org_id: str, name: str) -> str:
        response = await self.control.post(
            "/v1/projects", json={"organization_id": org_id, "name": name}, headers=auth
        )
        return expect(response, 201).json()["id"]

    async def api_key(self, auth: dict, project_id: str, name: str = "key") -> dict:
        response = await self.control.post(
            f"/v1/projects/{project_id}/api-keys", json={"name": name}, headers=auth
        )
        return expect(response, 201).json()

    # -- data plane ---------------------------------------------------------------

    async def ingest(
        self, key: str, events: list, *, idempotency_key: str | None = None, **body
    ) -> httpx.Response:
        headers = bearer(key)
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        payload = {"environment": "production", "events": events, **body}
        return await self.ingestion.post("/v1/ingest/logs", json=payload, headers=headers)

    async def accept(self, key: str, events: list, **kwargs) -> dict:
        return expect(await self.ingest(key, events, **kwargs), 202).json()

    async def search(self, tenant: Tenant, **body) -> httpx.Response:
        payload = {"project_id": tenant.project_id, "time_range": time_range(), **body}
        return await self.query.post("/v1/logs/search", json=payload, headers=tenant.auth)

    async def all_events(self, tenant: Tenant, *, page: int = 500, **body) -> list[dict]:
        events: list[dict] = []
        cursor = None
        # A cursor belongs to one query, so every page must ask for the same range.
        body.setdefault("time_range", time_range())
        for _ in range(200):
            extra = {"cursor": cursor} if cursor else {}
            response = expect(await self.search(tenant, limit=page, **body, **extra), 200).json()
            events += response["data"]
            cursor = response["pagination"]["next_cursor"]
            if not cursor:
                return events
        raise AssertionError("pagination did not end")

    # -- processing ---------------------------------------------------------------

    @asynccontextmanager
    async def worker(
        self, *, store=None, broker=None, lease: float | None = None, **options
    ) -> AsyncIterator[ProcessingWorker]:
        """A worker with its own connections, as a separate process would have."""
        settings = self.settings
        if lease is not None:
            settings = settings.model_copy(update={"broker_lease_seconds": lease})
        own_broker = create_broker(settings)
        own_store = create_log_store(settings)
        db = Database(settings.database_url)
        options.setdefault("backoff_base_seconds", 0.01)
        options.setdefault("backoff_max_seconds", 0.05)
        options.setdefault("consumer_id", f"worker-{uuid.uuid4().hex[:8]}")
        used_broker = broker(own_broker) if broker else own_broker
        worker = ProcessingWorker(
            broker=used_broker,
            store=store(own_store) if store else own_store,
            mappings=SqlMappingProvider(db),
            directory=SqlProjectDirectory(db),
            **options,
        )
        try:
            yield worker
        finally:
            # Hand the partitions back, as run_forever does on a clean stop. This goes
            # through the wrapper, so a "killed" worker can keep its lease.
            with contextlib.suppress(Exception):
                await used_broker.release(PROCESSING_GROUP, worker.consumer_id)
            await own_broker.close()
            await own_store.close()
            await db.close()

    async def lag(self) -> int:
        return await self.broker.lag(PROCESSING_GROUP)

    async def dead_letters(self) -> list:
        return await self.broker.dead_letters(PROCESSING_GROUP)

    async def drain(self, worker: ProcessingWorker | None = None, timeout: float = 30.0) -> None:
        if worker is None:
            async with self.worker() as own:
                await self.drain(own, timeout)
            return
        deadline = time.monotonic() + timeout
        while await self.lag():
            assert time.monotonic() < deadline, f"backlog not drained, lag={await self.lag()}"
            if not await worker.run_once(wait_seconds=0.05):
                await asyncio.sleep(0.02)

    # -- direct inspection of the log database ------------------------------------

    def rows(self, sql: str, params: tuple = ()) -> list[tuple]:
        return sql_rows(self.settings.store_sqlite_path, sql, params)

    def stored_ids(self, project_id: str) -> list[str]:
        if not Path(self.settings.store_sqlite_path).exists():
            return []
        found = self.rows("SELECT event_id FROM logs WHERE project_id = ?", (project_id,))
        return sorted(row[0] for row in found)


def sql_rows(path: str, sql: str, params: tuple = ()) -> list[tuple]:
    connection = sqlite3.connect(path, timeout=5)
    try:
        return connection.execute(sql, params).fetchall()
    finally:
        connection.close()


def database_bytes(path: str) -> bytes:
    """Every byte SQLite keeps for one database: main file, WAL and shared memory."""
    parts = [Path(path + suffix) for suffix in ("", "-wal", "-shm", "-journal")]
    assert parts[0].exists(), f"no database at {path}"
    return b"".join(part.read_bytes() for part in parts if part.exists())


def _client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://logsphere.test", timeout=30
    )


@asynccontextmanager
async def platform(tmp_path: Path, **overrides) -> AsyncIterator[Platform]:
    settings = make_settings(tmp_path, **overrides)
    async with runtime.api_application("control-plane", settings) as control:
        async with runtime.api_application("ingestion", settings) as ingestion:
            async with runtime.api_application("query", settings) as query:
                built = Platform(
                    settings,
                    {"control-plane": control, "ingestion": ingestion, "query": query},
                )
                try:
                    yield built
                finally:
                    await built.close()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@asynccontextmanager
async def serve(app) -> AsyncIterator[str]:
    """The given application on a real localhost socket, on this event loop."""
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=0,
        log_config=None,
        access_log=False,
        lifespan="off",
        timeout_graceful_shutdown=5,
    )
    server = uvicorn.Server(config)
    # Signals belong to pytest; this server is stopped with should_exit.
    server.capture_signals = contextlib.nullcontext
    task = asyncio.create_task(server.serve())
    try:
        async with asyncio.timeout(10):
            while not server.started:
                assert not task.done(), "server ended during startup"
                await asyncio.sleep(0.01)
        port = server.servers[0].sockets[0].getsockname()[1]
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, 15)


def json_lines(text: str) -> list[dict]:
    """Every non-empty line must be one JSON object."""
    records = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            raise AssertionError(f"line {number} is not JSON: {line[:200]!r}") from None
        assert isinstance(record, dict), f"line {number} is not an object: {line[:200]!r}"
        records.append(record)
    return records
