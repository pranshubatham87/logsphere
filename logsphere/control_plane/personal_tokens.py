"""Personal access tokens (``ls_pat_...``) for the management API.

A token acts as the user who created it, inside one organization and never above its
role cap; it is shown once, and only its keyed hash is stored. It is accepted by the
organization and project routes and by SqlProjectAuthorizer, and refused everywhere
that takes a user session only (these routes included: a token cannot mint tokens),
and by the ingestion API, which accepts ``ls_ingest_`` keys only.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from pydantic import Field
from sqlalchemy import func, select

from logsphere.contracts.errors import BadRequest, Conflict, NotFound
from logsphere.contracts.models import Role
from logsphere.control_plane import audit
from logsphere.control_plane.access import require_member
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.schemas import Name, PageLimit, PageOffset, RequestModel
from logsphere.control_plane.security import new_pat
from logsphere.control_plane.sessions import CurrentUser, current_user
from logsphere.control_plane.tables import PersonalAccessToken

router = APIRouter()

Authed = Annotated[CurrentUser, Depends(current_user)]
Ctx = Annotated[ControlPlane, Depends(get_context)]
Meta = Annotated[RequestMeta, Depends(get_meta)]


class TokenRequest(RequestModel):
    name: Name
    organization_id: UUID
    role_cap: Role = Role.MEMBER
    # No value means the token does not expire (it can still be revoked).
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


def _metadata(row: PersonalAccessToken) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "organization_id": row.organization_id,
        "role_cap": row.role_cap,
        "expires_at": row.expires_at,
        "revoked_at": row.revoked_at,
        "last_used_at": row.last_used_at,
        "created_at": row.created_at,
    }


@router.post("/v1/personal-access-tokens", status_code=201)
async def create_token(body: TokenRequest, user: Authed, ctx: Ctx, meta: Meta) -> dict:
    options = ctx.options
    if body.expires_in_days is not None and timedelta(days=body.expires_in_days) > options.pat_max_ttl:
        raise BadRequest("The expiry is longer than allowed", code="TTL_TOO_LONG")
    async with ctx.db.transaction() as session:
        # The cap cannot exceed the creator's own role today (and is re-applied on every use).
        await require_member(session, user, body.organization_id, body.role_cap, lock=True)
        active = await session.scalar(
            select(func.count())
            .select_from(PersonalAccessToken)
            .where(
                PersonalAccessToken.user_id == user.user_id,
                PersonalAccessToken.organization_id == body.organization_id,
                PersonalAccessToken.revoked_at.is_(None),
            )
        )
        if active >= options.max_pats_per_user_and_org:
            raise Conflict("Token limit reached", code="LIMIT_REACHED")
        now = ctx.clock()
        token_id, token = new_pat()
        row = PersonalAccessToken(
            id=token_id,
            user_id=user.user_id,
            organization_id=body.organization_id,
            name=body.name,
            token_hash=ctx.secrets.digest("pat", token),
            role_cap=body.role_cap.value,
            expires_at=(
                now + timedelta(days=body.expires_in_days)
                if body.expires_in_days is not None
                else None
            ),
            created_at=now,
        )
        session.add(row)
        audit.record(
            session,
            now=now,
            action="pat.created",
            target_type="personal_access_token",
            target_id=token_id,
            organization_id=body.organization_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={
                "role_cap": row.role_cap,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            },
        )
    # The only time the secret leaves the server.
    return {**_metadata(row), "token": token}


@router.get("/v1/personal-access-tokens")
async def list_tokens(
    user: Authed,
    ctx: Ctx,
    organization_id: UUID | None = None,
    limit: Annotated[PageLimit, Query()] = 100,
    offset: Annotated[PageOffset, Query()] = 0,
) -> dict:
    """Your own tokens. Secrets are never shown."""
    async with ctx.db.read() as session:
        statement = select(PersonalAccessToken).where(PersonalAccessToken.user_id == user.user_id)
        if organization_id is not None:
            statement = statement.where(PersonalAccessToken.organization_id == organization_id)
        rows = (
            await session.scalars(
                statement.order_by(PersonalAccessToken.created_at.desc(), PersonalAccessToken.id)
                .limit(limit)
                .offset(offset)
            )
        ).all()
    return {"data": [_metadata(row) for row in rows]}


@router.delete("/v1/personal-access-tokens/{token_id}", status_code=204)
async def revoke_token(token_id: UUID, user: Authed, ctx: Ctx, meta: Meta) -> Response:
    """Takes effect with the commit: every request reads the database. Repeatable."""
    async with ctx.db.transaction() as session:
        row = await session.scalar(
            select(PersonalAccessToken).where(
                PersonalAccessToken.id == token_id, PersonalAccessToken.user_id == user.user_id
            )
        )
        if row is None:
            raise NotFound("Token not found")
        if row.revoked_at is None:
            now = ctx.clock()
            row.revoked_at = now
            audit.record(
                session,
                now=now,
                action="pat.revoked",
                target_type="personal_access_token",
                target_id=token_id,
                organization_id=row.organization_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
            )
    return Response(status_code=204)
