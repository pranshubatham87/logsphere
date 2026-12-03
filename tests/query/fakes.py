"""Fakes owned by the query tests: an authorizer and a tenant-aware in-memory LogStore."""

from __future__ import annotations

import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import httpx

from logsphere.contracts.errors import NotFound, Unauthorized
from logsphere.contracts.models import AccessContext, ProcessedEvent, Role, Severity
from logsphere.contracts.query import (
    AggregateBucket,
    FieldInfo,
    LogQuery,
    SearchPage,
    SortOrder,
)
from logsphere.query.main import QueryLimits, create_app

SECRET = "q" * 32


def now() -> datetime:
    return datetime.now(timezone.utc)


class Tenant:
    """One organization with one project and one member token."""

    def __init__(self, name: str, **plan) -> None:
        self.name = name
        self.token = f"user-token-{name}"
        self.access = AccessContext(
            user_id=uuid4(), tenant_id=uuid4(), project_id=uuid4(), role=Role.VIEWER, **plan
        )

    @property
    def tenant_id(self) -> UUID:
        return self.access.tenant_id

    @property
    def project_id(self) -> UUID:
        return self.access.project_id

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


class FakeAuthorizer:
    def __init__(self, *tenants: Tenant) -> None:
        self.grants = {(t.token, t.project_id): t.access for t in tenants}
        self.tokens = {t.token for t in tenants}
        self.calls: list[tuple[str, UUID]] = []
        self.error: BaseException | None = None
        self.delay: asyncio.Event | None = None

    async def authorize(self, token: str, project_id: UUID) -> AccessContext:
        self.calls.append((token, project_id))
        if self.delay is not None:
            await self.delay.wait()
        if self.error is not None:
            raise self.error
        if token not in self.tokens:
            raise Unauthorized("Invalid access token")
        access = self.grants.get((token, project_id))
        if access is None:
            raise NotFound("Project not found")
        return access


class FakeStore:
    """Keyset paging over a list. `gate` holds calls open; `error` makes them fail."""

    def __init__(self) -> None:
        self.events: list[ProcessedEvent] = []
        self.calls: Counter[str] = Counter()
        self.queries: list[LogQuery] = []
        self.arguments: list[tuple] = []
        self.gate: asyncio.Event | None = None
        self.error: BaseException | None = None
        self.running = 0
        self.max_running = 0
        self.cancelled = 0
        self.ignore_cancel = False
        self.buckets: list[AggregateBucket] = []
        self.field_info: list[FieldInfo] = []

    async def _enter(self, name: str) -> None:
        self.calls[name] += 1
        self.running += 1
        self.max_running = max(self.max_running, self.running)
        try:
            if self.gate is not None:
                try:
                    await self.gate.wait()
                except asyncio.CancelledError:
                    self.cancelled += 1
                    if not self.ignore_cancel:
                        raise
                    await self.gate.wait()
            if self.error is not None:
                raise self.error
        finally:
            self.running -= 1

    def _mine(self, tenant_id: UUID, project_id: UUID) -> list[ProcessedEvent]:
        return [
            e for e in self.events if e.tenant_id == tenant_id and e.project_id == project_id
        ]

    async def search(self, query: LogQuery) -> SearchPage:
        self.queries.append(query)
        await self._enter("search")
        rows = [
            e
            for e in self._mine(query.tenant_id, query.project_id)
            if query.start <= e.timestamp < query.end
        ]
        descending = query.sort is SortOrder.DESC
        rows.sort(key=lambda e: (e.timestamp, e.event_id), reverse=descending)
        if query.cursor is not None:
            mark = (query.cursor.timestamp, query.cursor.event_id)
            rows = [
                e
                for e in rows
                if ((e.timestamp, e.event_id) < mark) == descending
                and (e.timestamp, e.event_id) != mark
            ]
        return SearchPage(events=tuple(rows[: query.limit]), has_more=len(rows) > query.limit)

    async def get_event(self, tenant_id, project_id, event_id):
        self.arguments.append((tenant_id, project_id, event_id))
        await self._enter("get_event")
        return next(
            (e for e in self._mine(tenant_id, project_id) if e.event_id == event_id), None
        )

    async def fields(self, tenant_id, project_id, start, end, limit):
        self.arguments.append((tenant_id, project_id, start, end, limit))
        await self._enter("fields")
        return self.field_info

    async def aggregate(self, query, interval_seconds, group_by):
        self.queries.append(query)
        self.arguments.append((interval_seconds, group_by))
        await self._enter("aggregate")
        return self.buckets

    async def ping(self) -> None:
        if self.error is not None:
            raise self.error

    async def write_batch(self, events):
        raise AssertionError("the query API must never write")

    async def delete_project(self, tenant_id, project_id):
        raise AssertionError("the query API must never delete")

    async def purge_expired(self, at):
        raise AssertionError("the query API must never delete")

    async def close(self) -> None:
        raise AssertionError("the app does not own the store")


def make_event(tenant: Tenant, event_id: str, *, age: timedelta = timedelta(minutes=5), **extra):
    at = now() - age
    values = dict(
        tenant_id=tenant.tenant_id,
        project_id=tenant.project_id,
        event_id=event_id,
        batch_id="b1",
        environment="production",
        timestamp=at,
        received_at=at,
        ingested_at=at,
        expires_at=now() + timedelta(days=1),
        level=Severity.ERROR,
        service="payments",
        message=f"message {event_id} of {tenant.name}",
        attributes={"order_id": event_id},
        raw_event=f"RAW-{tenant.name}-{event_id}",
    )
    values.update(extra)
    return ProcessedEvent(**values)


def time_range(hours_back: float = 1.0) -> dict[str, str]:
    end = now() + timedelta(minutes=1)
    return {"from": (end - timedelta(hours=hours_back)).isoformat(), "to": end.isoformat()}


def search_body(tenant: Tenant, **extra) -> dict:
    return {"project_id": str(tenant.project_id), "time_range": time_range(), **extra}


@asynccontextmanager
async def serve_app(*, settings, authorizer, store, limits: QueryLimits | None = None):
    app = create_app(settings, authorizer=authorizer, store=store, limits=limits)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        yield client, app


async def until(condition, *, turns: int = 2000) -> None:
    """Yield to the event loop until the condition holds. No wall-clock sleeping."""
    for _ in range(turns):
        if condition():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition was never reached")
