"""Access-token and personal-access-token authentication, shared by the APIs and the
query authorizer.

Dependencies for routes:

* ``current_user``: a user session only. Account-level routes (creating organizations,
  accepting invitations, MFA, token management) use it, so a personal access token can
  never reach them.
* ``current_actor``: a session or a personal access token. Organization and project
  routes use it; the authorization table in access.py applies the token's scope.
* ``current_user_ungated``: a user session that is not blocked by the "administrators
  need MFA" option, for the routes needed to satisfy it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.common.http import bearer_token
from logsphere.contracts.errors import Forbidden, Unauthorized
from logsphere.contracts.models import Role
from logsphere.control_plane.access import TokenScope
from logsphere.control_plane.context import ControlOptions, ControlPlane, get_context
from logsphere.control_plane.security import (
    PAT_PREFIX,
    SecretHasher,
    TokenKind,
    parse_pat,
    parse_user_token,
)
from logsphere.control_plane.tables import Member, PersonalAccessToken, User, UserMfa, UserSession

_BAD_TOKEN = "Invalid or expired access token"


@dataclass(frozen=True)
class CurrentUser:
    user_id: UUID
    email: str
    # The session id, or the token id for a personal access token.
    session_id: UUID
    created_at: datetime
    verified_at: datetime | None = None
    # Set only for personal access tokens.
    scope: TokenScope | None = None


async def authenticate_access_token(
    session: AsyncSession, hasher: SecretHasher, token: str, now: datetime
) -> CurrentUser:
    """Raise Unauthorized unless token is the live access token of an active user.

    Ingestion keys and personal access tokens do not parse as access tokens.
    """
    session_id = parse_user_token(TokenKind.ACCESS, token)
    if session_id is None:
        raise Unauthorized(_BAD_TOKEN)
    row = (
        await session.execute(
            select(UserSession, User)
            .join(User, User.id == UserSession.user_id)
            .where(UserSession.id == session_id)
        )
    ).first()
    login = row[0] if row else None
    valid = hasher.matches("access", token, login.access_hash if login else None)
    if (
        not valid
        or login is None
        or login.revoked_at is not None
        or login.access_expires_at <= now
        or login.expires_at <= now
        or row[1].status != "active"
    ):
        raise Unauthorized(_BAD_TOKEN)
    user = row[1]
    return CurrentUser(user.id, user.email, login.id, user.created_at, user.verified_at)


async def authenticate_pat(
    session: AsyncSession, hasher: SecretHasher, token: str, now: datetime
) -> CurrentUser:
    """Raise Unauthorized unless token is a live personal access token of an active user."""
    token_id = parse_pat(token)
    if token_id is None:
        raise Unauthorized(_BAD_TOKEN)
    row = (
        await session.execute(
            select(PersonalAccessToken, User)
            .join(User, User.id == PersonalAccessToken.user_id)
            .where(PersonalAccessToken.id == token_id)
        )
    ).first()
    pat = row[0] if row else None
    valid = hasher.matches("pat", token, pat.token_hash if pat else None)
    if (
        not valid
        or pat is None
        or pat.revoked_at is not None
        or (pat.expires_at is not None and pat.expires_at <= now)
        or row[1].status != "active"
    ):
        raise Unauthorized(_BAD_TOKEN)
    user = row[1]
    return CurrentUser(
        user.id,
        user.email,
        pat.id,
        user.created_at,
        user.verified_at,
        TokenScope(pat.organization_id, Role(pat.role_cap)),
    )


async def authenticate_actor(
    session: AsyncSession, hasher: SecretHasher, token: str, now: datetime
) -> CurrentUser:
    """A session access token or a personal access token. Nothing else parses."""
    if token.startswith(PAT_PREFIX):
        return await authenticate_pat(session, hasher, token, now)
    return await authenticate_access_token(session, hasher, token, now)


async def require_mfa_if_needed(
    session: AsyncSession, options: ControlOptions, user_id: UUID
) -> None:
    """With ControlOptions.require_mfa_for_admins, owners and admins need confirmed MFA."""
    if not options.require_mfa_for_admins:
        return
    enrolled = await session.scalar(
        select(UserMfa.user_id).where(
            UserMfa.user_id == user_id, UserMfa.confirmed_at.is_not(None)
        )
    )
    if enrolled is not None:
        return
    privileged = await session.scalar(
        select(Member.user_id)
        .where(Member.user_id == user_id, Member.role.in_((Role.ADMIN.value, Role.OWNER.value)))
        .limit(1)
    )
    if privileged is not None:
        raise Forbidden(
            "Administrators must enable multi-factor authentication first", code="MFA_REQUIRED"
        )


async def current_user_ungated(
    request: Request, ctx: Annotated[ControlPlane, Depends(get_context)]
) -> CurrentUser:
    token = bearer_token(request)
    async with ctx.db.read() as session:
        return await authenticate_access_token(session, ctx.secrets, token, ctx.clock())


async def current_user(
    request: Request, ctx: Annotated[ControlPlane, Depends(get_context)]
) -> CurrentUser:
    token = bearer_token(request)
    async with ctx.db.read() as session:
        user = await authenticate_access_token(session, ctx.secrets, token, ctx.clock())
        await require_mfa_if_needed(session, ctx.options, user.user_id)
    return user


async def current_actor(
    request: Request, ctx: Annotated[ControlPlane, Depends(get_context)]
) -> CurrentUser:
    token = bearer_token(request)
    async with ctx.db.read() as session:
        user = await authenticate_actor(session, ctx.secrets, token, ctx.clock())
        await require_mfa_if_needed(session, ctx.options, user.user_id)
    if user.scope is not None:
        ctx.pat_usage.touch(user.session_id)
    return user
