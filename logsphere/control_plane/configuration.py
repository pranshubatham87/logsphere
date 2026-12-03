"""Versioned field mappings and retention.

A mapping version is immutable. The newest version is the active one and is
stamped on newly authenticated ingestion requests.
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from fastapi import Path as PathParam
from pydantic import Field, field_validator
from sqlalchemy import func, select

from logsphere.contracts.errors import Conflict, NotFound
from logsphere.contracts.models import FieldMapping, Role
from logsphere.control_plane import audit
from logsphere.control_plane.access import require_project
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.plans import get_plan
from logsphere.control_plane.projects import check_retention
from logsphere.control_plane.schemas import PageLimit, RequestModel, has_control_characters
from logsphere.control_plane.sessions import CurrentUser, current_actor
from logsphere.control_plane.tables import FieldMappingRow

router = APIRouter()

Authed = Annotated[CurrentUser, Depends(current_actor)]
Ctx = Annotated[ControlPlane, Depends(get_context)]
Meta = Annotated[RequestMeta, Depends(get_meta)]

CANONICAL_FIELDS = frozenset(
    {"timestamp", "level", "message", "service", "trace_id", "span_id", "request_id"}
)
MAX_PATH_LENGTH = 256
MAX_PATH_SEGMENTS = 16
MAX_DEFAULT_LENGTH = 1024
MAX_REDACT_FIELDS = 100


def _check_names(names: object) -> None:
    if not set(names) <= CANONICAL_FIELDS:
        raise ValueError(f"keys must be among {sorted(CANONICAL_FIELDS)}")


class MappingRequest(RequestModel):
    fields: dict[str, str] = Field(default_factory=dict)
    defaults: dict[str, str] = Field(default_factory=dict)
    redact_fields: tuple[str, ...] = Field(default=(), max_length=MAX_REDACT_FIELDS)
    keep_raw: bool = True

    @field_validator("fields")
    @classmethod
    def _paths(cls, value: dict[str, str]) -> dict[str, str]:
        _check_names(value)
        for path in value.values():
            segments = path.split(".")
            if (
                len(path) > MAX_PATH_LENGTH
                or len(segments) > MAX_PATH_SEGMENTS
                or not all(segments)
                or has_control_characters(path)
            ):
                raise ValueError("each path must be a bounded dotted path without empty parts")
        return value

    @field_validator("defaults")
    @classmethod
    def _default_values(cls, value: dict[str, str]) -> dict[str, str]:
        _check_names(value)
        if any(len(v) > MAX_DEFAULT_LENGTH or has_control_characters(v) for v in value.values()):
            raise ValueError("default values must be short printable strings")
        return value

    @field_validator("redact_fields")
    @classmethod
    def _redacted_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not 1 <= len(v) <= 128 or has_control_characters(v) for v in value):
            raise ValueError("redact_fields entries must be 1 to 128 printable characters")
        if any("." in v for v in value):
            # Entries match key names at any depth; a path would silently match nothing.
            raise ValueError("redact_fields takes key names, not dotted paths")
        return value


class RetentionRequest(RequestModel):
    retention_days: int = Field(ge=1, le=36_500)


def mapping_from_row(row: FieldMappingRow) -> FieldMapping:
    return FieldMapping.model_validate({**row.mapping_json, "version": row.version})


def _mapping_view(row: FieldMappingRow) -> dict:
    return {
        **mapping_from_row(row).model_dump(mode="json"),
        "created_by": row.created_by,
        "created_at": row.created_at,
    }


@router.post("/v1/projects/{project_id}/field-mappings", status_code=201)
async def create_mapping(
    project_id: UUID, body: MappingRequest, user: Authed, ctx: Ctx, meta: Meta
) -> dict:
    async with ctx.db.transaction() as session:
        access = await require_project(
            session, user, project_id, Role.ADMIN, lock=True, active=True
        )
        # Safe under the lock; the unique constraint is the backstop.
        latest = await session.scalar(
            select(func.max(FieldMappingRow.version)).where(
                FieldMappingRow.project_id == project_id
            )
        )
        version = (latest or 0) + 1
        if version > ctx.options.max_mapping_versions:
            raise Conflict("Mapping version limit reached", code="LIMIT_REACHED")
        now = ctx.clock()
        row = FieldMappingRow(
            project_id=project_id,
            version=version,
            mapping_json=body.model_dump(mode="json"),
            created_by=user.user_id,
            created_at=now,
        )
        session.add(row)
        audit.record(
            session,
            now=now,
            action="mapping.created",
            target_type="field_mapping",
            target_id=version,
            organization_id=access.organization.id,
            project_id=project_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"version": version, "keep_raw": body.keep_raw},
        )
    return _mapping_view(row)


@router.get("/v1/projects/{project_id}/field-mappings")
async def list_mappings(
    project_id: UUID,
    user: Authed,
    ctx: Ctx,
    limit: Annotated[PageLimit, Query()] = 50,
    before_version: Annotated[int | None, Query(ge=1, le=2**31 - 1)] = None,
) -> dict:
    """Newest first; the first entry of the first page is the active mapping."""
    async with ctx.db.read() as session:
        await require_project(session, user, project_id, Role.VIEWER)
        statement = select(FieldMappingRow).where(FieldMappingRow.project_id == project_id)
        if before_version is not None:
            statement = statement.where(FieldMappingRow.version < before_version)
        rows = (
            await session.scalars(
                statement.order_by(FieldMappingRow.version.desc()).limit(limit)
            )
        ).all()
    return {"data": [_mapping_view(row) for row in rows]}


@router.get("/v1/projects/{project_id}/field-mappings/{version}")
async def get_mapping(
    project_id: UUID,
    version: Annotated[int, PathParam(ge=1, le=2**31 - 1)],
    user: Authed,
    ctx: Ctx,
) -> dict:
    async with ctx.db.read() as session:
        await require_project(session, user, project_id, Role.VIEWER)
        row = await session.scalar(
            select(FieldMappingRow).where(
                FieldMappingRow.project_id == project_id, FieldMappingRow.version == version
            )
        )
    if row is None:
        raise NotFound("Mapping version not found")
    return _mapping_view(row)


@router.put("/v1/projects/{project_id}/retention")
async def update_retention(
    project_id: UUID, body: RetentionRequest, user: Authed, ctx: Ctx, meta: Meta
) -> dict:
    """Applies to events accepted from now on; stored events keep their expiry."""
    async with ctx.db.transaction() as session:
        access = await require_project(
            session, user, project_id, Role.ADMIN, lock=True, active=True
        )
        check_retention(body.retention_days, get_plan(access.organization.plan_id))
        old = access.project.retention_days
        access.project.retention_days = body.retention_days
        audit.record(
            session,
            now=ctx.clock(),
            action="retention.updated",
            target_type="project",
            target_id=project_id,
            organization_id=access.organization.id,
            project_id=project_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"old_days": old, "new_days": body.retention_days},
        )
    return {"project_id": project_id, "retention_days": body.retention_days}
