"""Shared helpers of the alerting and notification tests (real SQLite metadata and log stores)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select

from logsphere.contracts.errors import NotFound, Unauthorized
from logsphere.contracts.models import AccessContext, ProcessedEvent, Role, Severity
from logsphere.control_plane.db import Database
from logsphere.control_plane.tables import Organization, Project

SECRET = "alerting-test-secret-key-0123456789abcdef"


def now() -> datetime:
    return datetime.now(UTC)


async def make_project(db: Database, *, status: str = "active", retention_days: int = 7):
    tenant, project = uuid4(), uuid4()
    async with db.transaction() as session:
        session.add(
            Organization(id=tenant, name="Org", plan_id="free", status="active", created_at=now())
        )
        await session.flush()
        session.add(
            Project(
                id=project,
                organization_id=tenant,
                name="P",
                status=status,
                retention_days=retention_days,
                created_at=now(),
            )
        )
    return tenant, project


async def set_project_status(db: Database, project: UUID, status: str) -> None:
    async with db.transaction() as session:
        row = await session.get(Project, project)
        row.status = status


class Actor:
    def __init__(self, token: str, tenant: UUID, project: UUID, role: Role) -> None:
        self.token = token
        self.access = AccessContext(
            user_id=uuid4(), tenant_id=tenant, project_id=project, role=role
        )

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


class FakeAuthorizer:
    """Token to (project -> access). Unknown token: Unauthorized; no grant: NotFound."""

    def __init__(self) -> None:
        self.grants: dict[tuple[str, UUID], AccessContext] = {}
        self.tokens: set[str] = set()
        self.error: Exception | None = None

    def add(self, actor: Actor) -> Actor:
        self.tokens.add(actor.token)
        self.grants[(actor.token, actor.access.project_id)] = actor.access
        return actor

    async def authorize(self, token: str, project_id: UUID) -> AccessContext:
        if self.error is not None:
            raise self.error
        if token not in self.tokens:
            raise Unauthorized("Invalid access token")
        access = self.grants.get((token, project_id))
        if access is None:
            raise NotFound("Project not found")
        return access


def event(
    tenant: UUID,
    project: UUID,
    *,
    at: datetime,
    service: str = "payments",
    level: Severity = Severity.ERROR,
    event_id: str | None = None,
) -> ProcessedEvent:
    return ProcessedEvent(
        tenant_id=tenant,
        project_id=project,
        event_id=event_id or uuid4().hex,
        batch_id="b",
        environment="production",
        timestamp=at,
        received_at=at,
        ingested_at=at,
        expires_at=now() + timedelta(days=30),
        level=level,
        service=service,
        message="boom",
    )


async def write_events(store, tenant, project, count, *, at: datetime, **kwargs) -> None:
    await store.write_batch(
        [event(tenant, project, at=at - timedelta(milliseconds=i), **kwargs) for i in range(count)]
    )


async def table_rows(db: Database, model):
    async with db.read() as session:
        return list((await session.scalars(select(model))).all())


def rule_payload(**overrides) -> dict:
    body = {
        "name": "errors",
        "window_seconds": 300,
        "condition": {"field": "level", "operator": "equals", "value": "ERROR"},
        "threshold": {"operator": "greater_than", "value": 5},
        "severity": "critical",
        "cooldown_seconds": 0,
        "destination_ids": [],
    }
    body.update(overrides)
    return body
