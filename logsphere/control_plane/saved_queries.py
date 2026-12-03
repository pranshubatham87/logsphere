"""Saved queries. They hold structured filters only, never SQL."""

from __future__ import annotations

import math
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Response
from pydantic import Field, field_validator, model_validator
from sqlalchemy import func, select

from logsphere.contracts.errors import Conflict, NotFound
from logsphere.contracts.models import Role
from logsphere.contracts.query import (
    MAX_FILTERS,
    MAX_PAGE_SIZE,
    MAX_VALUE_LENGTH,
    Filter,
    SortOrder,
)
from logsphere.control_plane import audit
from logsphere.control_plane.access import check_role, require_project
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.schemas import Name, PageLimit, PageOffset, RequestModel
from logsphere.control_plane.sessions import CurrentUser, current_actor
from logsphere.control_plane.tables import SavedQuery

router = APIRouter()

Authed = Annotated[CurrentUser, Depends(current_actor)]
Ctx = Annotated[ControlPlane, Depends(get_context)]
Meta = Annotated[RequestMeta, Depends(get_meta)]


class QuerySpec(RequestModel):
    # A relative window, so a saved query stays useful. The plan limit applies when it runs.
    range_seconds: int | None = Field(default=None, ge=1, le=366 * 86_400)
    filters: tuple[Filter, ...] = Field(default=(), max_length=MAX_FILTERS)
    search_text: str | None = Field(default=None, max_length=MAX_VALUE_LENGTH)
    sort: SortOrder = SortOrder.DESC
    limit: int = Field(default=100, ge=1, le=MAX_PAGE_SIZE)

    @field_validator("search_text")
    @classmethod
    def _no_null_byte(cls, value: str | None) -> str | None:
        if value is not None and "\x00" in value:
            raise ValueError("must not contain a null byte")
        return value

    @model_validator(mode="after")
    def _storable(self) -> QuerySpec:
        texts = [self.search_text]
        for item in self.filters:
            texts += item.value if isinstance(item.value, tuple) else [item.value]
        for text in texts:
            if isinstance(text, str) and any("\ud800" <= char <= "\udfff" for char in text):
                raise ValueError("text contains invalid characters")
        if any(isinstance(t, float) and not math.isfinite(t) for t in texts):
            raise ValueError("numbers must be finite")
        return self


class SavedQueryRequest(RequestModel):
    project_id: UUID
    name: Name
    query: QuerySpec


def _view(row: SavedQuery) -> dict:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "owner_id": row.owner_id,
        "name": row.name,
        "query": row.query_json,
        "created_at": row.created_at,
    }


@router.post("/v1/queries", status_code=201)
async def save_query(body: SavedQueryRequest, user: Authed, ctx: Ctx, meta: Meta) -> dict:
    stored = body.query.model_dump(mode="json")
    async with ctx.db.transaction() as session:
        access = await require_project(
            session, user, body.project_id, Role.MEMBER, lock=True, active=True
        )
        count = await session.scalar(
            select(func.count())
            .select_from(SavedQuery)
            .where(SavedQuery.project_id == body.project_id)
        )
        if count >= ctx.options.max_saved_queries_per_project:
            raise Conflict("Saved query limit reached", code="LIMIT_REACHED")
        now = ctx.clock()
        row = SavedQuery(
            id=uuid4(),
            project_id=body.project_id,
            owner_id=user.user_id,
            name=body.name,
            query_json=stored,
            created_at=now,
        )
        session.add(row)
        # The query itself (filters, search text) can contain customer data: not recorded.
        audit.record(
            session,
            now=now,
            action="saved_query.created",
            target_type="saved_query",
            target_id=row.id,
            organization_id=access.organization.id,
            project_id=body.project_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
        )
    return _view(row)


@router.get("/v1/queries")
async def list_queries(
    project_id: UUID,
    user: Authed,
    ctx: Ctx,
    limit: Annotated[PageLimit, Query()] = 100,
    offset: Annotated[PageOffset, Query()] = 0,
) -> dict:
    """Saved queries are shared by everyone who can see the project."""
    async with ctx.db.read() as session:
        await require_project(session, user, project_id, Role.VIEWER)
        rows = (
            await session.scalars(
                select(SavedQuery)
                .where(SavedQuery.project_id == project_id)
                .order_by(SavedQuery.created_at, SavedQuery.id)
                .limit(limit)
                .offset(offset)
            )
        ).all()
    return {"data": [_view(row) for row in rows]}


@router.delete("/v1/queries/{query_id}", status_code=204)
async def delete_query(query_id: UUID, user: Authed, ctx: Ctx, meta: Meta) -> Response:
    """Members delete their own; admins delete any."""
    missing = "Saved query not found"
    async with ctx.db.transaction() as session:
        project_id = await session.scalar(
            select(SavedQuery.project_id).where(SavedQuery.id == query_id)
        )
        if project_id is None:
            raise NotFound(missing)
        access = await require_project(
            session, user, project_id, Role.MEMBER, lock=True, not_found=missing
        )
        row = await session.scalar(select(SavedQuery).where(SavedQuery.id == query_id))
        if row is None:
            raise NotFound(missing)
        if row.owner_id != user.user_id:
            check_role(access.role, Role.ADMIN)
        await session.delete(row)
        audit.record(
            session,
            now=ctx.clock(),
            action="saved_query.deleted",
            target_type="saved_query",
            target_id=query_id,
            organization_id=access.organization.id,
            project_id=project_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
        )
    return Response(status_code=204)
