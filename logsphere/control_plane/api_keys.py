"""Ingestion API keys. The secret is returned once; only its keyed hash is stored.

Rotation: create a new key, deploy it, then revoke the old one.
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Response
from pydantic import Field
from sqlalchemy import func, select

from logsphere.contracts.errors import Conflict, NotFound
from logsphere.contracts.models import Role, Scope
from logsphere.control_plane import audit
from logsphere.control_plane.access import require_project
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.schemas import Name, PageLimit, PageOffset, RequestModel
from logsphere.control_plane.security import new_ingest_key
from logsphere.control_plane.sessions import CurrentUser, current_actor
from logsphere.control_plane.tables import ApiKey

router = APIRouter()

Authed = Annotated[CurrentUser, Depends(current_actor)]
Ctx = Annotated[ControlPlane, Depends(get_context)]
Meta = Annotated[RequestMeta, Depends(get_meta)]


class ApiKeyRequest(RequestModel):
    name: Name
    scopes: set[Scope] = Field(default_factory=lambda: {Scope.INGEST}, min_length=1)


def _metadata(key: ApiKey) -> dict:
    return {
        "id": key.id,
        "project_id": key.project_id,
        "name": key.name,
        "prefix": key.prefix,
        "scopes": key.scopes,
        "created_by": key.created_by,
        "created_at": key.created_at,
        "revoked_at": key.revoked_at,
    }


@router.post("/v1/projects/{project_id}/api-keys", status_code=201)
async def create_api_key(
    project_id: UUID, body: ApiKeyRequest, user: Authed, ctx: Ctx, meta: Meta
) -> dict:
    async with ctx.db.transaction() as session:
        access = await require_project(
            session, user, project_id, Role.ADMIN, lock=True, active=True
        )
        active = await session.scalar(
            select(func.count())
            .select_from(ApiKey)
            .where(ApiKey.project_id == project_id, ApiKey.revoked_at.is_(None))
        )
        if active >= ctx.options.max_active_keys_per_project:
            raise Conflict("Active API key limit reached", code="LIMIT_REACHED")
        prefix, token = new_ingest_key()
        now = ctx.clock()
        key = ApiKey(
            id=uuid4(),
            project_id=project_id,
            name=body.name,
            prefix=prefix,
            key_hash=ctx.secrets.digest("api_key", token),
            scopes=sorted(s.value for s in body.scopes),
            created_by=user.user_id,
            created_at=now,
        )
        session.add(key)
        audit.record(
            session,
            now=now,
            action="api_key.created",
            target_type="api_key",
            target_id=key.id,
            organization_id=access.organization.id,
            project_id=project_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"prefix": prefix, "scopes": key.scopes},
        )
    # The only time the secret leaves the server.
    return {**_metadata(key), "key": token}


@router.get("/v1/projects/{project_id}/api-keys")
async def list_api_keys(
    project_id: UUID,
    user: Authed,
    ctx: Ctx,
    limit: Annotated[PageLimit, Query()] = 100,
    offset: Annotated[PageOffset, Query()] = 0,
) -> dict:
    async with ctx.db.read() as session:
        await require_project(session, user, project_id, Role.MEMBER)
        rows = (
            await session.scalars(
                select(ApiKey)
                .where(ApiKey.project_id == project_id)
                .order_by(ApiKey.created_at.desc(), ApiKey.id)
                .limit(limit)
                .offset(offset)
            )
        ).all()
    return {"data": [_metadata(row) for row in rows]}


@router.delete("/v1/api-keys/{key_id}", status_code=204)
async def revoke_api_key(key_id: UUID, user: Authed, ctx: Ctx, meta: Meta) -> Response:
    """Takes effect with the commit: verification reads the database every time."""
    missing = "API key not found"
    async with ctx.db.transaction() as session:
        project_id = await session.scalar(select(ApiKey.project_id).where(ApiKey.id == key_id))
        if project_id is None:
            raise NotFound(missing)
        access = await require_project(
            session, user, project_id, Role.ADMIN, lock=True, not_found=missing
        )
        key = await session.scalar(select(ApiKey).where(ApiKey.id == key_id))
        if key is None:
            raise NotFound(missing)
        if key.revoked_at is None:
            now = ctx.clock()
            key.revoked_at = now
            audit.record(
                session,
                now=now,
                action="api_key.revoked",
                target_type="api_key",
                target_id=key_id,
                organization_id=access.organization.id,
                project_id=project_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
                details={"prefix": key.prefix},
            )
    return Response(status_code=204)
