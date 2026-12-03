"""Shared helpers for usage tests: a real SQLite metadata database with seeded projects."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import select

import logsphere.usage.tables  # noqa: F401  (registers the tables on Base before create_all)
from logsphere.control_plane.db import Database
from logsphere.control_plane.tables import Organization, Project
from logsphere.usage.tables import UsageBatch, UsageHourly

T0 = datetime(2026, 11, 30, 12, 0, 0, tzinfo=UTC)


def url_for(path) -> str:
    return f"sqlite+aiosqlite:///{path}"


async def open_database(path) -> Database:
    db = Database(url_for(path))
    await db.create_schema()
    return db


async def seed_project(
    db: Database, org_id: UUID | None = None, project_id: UUID | None = None
) -> tuple[UUID, UUID]:
    """Returns (tenant_id, project_id); the tenant is the organization."""
    org_id, project_id = org_id or uuid4(), project_id or uuid4()
    async with db.transaction() as session:
        session.add(Organization(id=org_id, name="org", plan_id="free", created_at=T0))
        await session.flush()
        session.add(
            Project(id=project_id, organization_id=org_id, name="p", retention_days=7, created_at=T0)
        )
    return org_id, project_id


async def hourly(db: Database, project_id: UUID) -> dict[datetime, tuple[int, int]]:
    async with db.read() as session:
        rows = (
            await session.execute(
                select(UsageHourly.hour_start, UsageHourly.events, UsageHourly.bytes).where(
                    UsageHourly.project_id == project_id
                )
            )
        ).all()
    return {hour: (events, size) for hour, events, size in rows}


async def total(db: Database, project_id: UUID) -> tuple[int, int]:
    values = (await hourly(db, project_id)).values()
    return sum(v[0] for v in values), sum(v[1] for v in values)


async def batch_ids(db: Database, project_id: UUID) -> set[str]:
    async with db.read() as session:
        rows = await session.execute(
            select(UsageBatch.batch_id).where(UsageBatch.project_id == project_id)
        )
    return {row[0] for row in rows}
