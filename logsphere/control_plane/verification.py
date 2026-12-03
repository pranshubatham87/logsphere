"""Email verification (ControlOptions.require_email_verification).

The token travels only by mail. Requesting a link is a no-op for an already verified
address. With the option on, creating organizations and inviting people need a
verified address; with it off (the default) the routes still work but nothing depends
on them.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, Response
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.contracts.errors import BadRequest
from logsphere.control_plane import audit, throttle
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.schemas import RequestModel, Token
from logsphere.control_plane.security import TokenKind, new_user_token, parse_user_token
from logsphere.control_plane.sessions import CurrentUser, current_user_ungated
from logsphere.control_plane.tables import EmailVerificationToken, User

router = APIRouter()


class VerifyEmailRequest(RequestModel):
    token: Token


async def issue_token(
    ctx: ControlPlane, session: AsyncSession, user_id: UUID, now: datetime
) -> str:
    """Create the user's only valid verification token. Call inside a transaction."""
    await session.execute(
        delete(EmailVerificationToken).where(EmailVerificationToken.user_id == user_id)
    )
    token_id, token = new_user_token(TokenKind.EMAIL_VERIFICATION)
    session.add(
        EmailVerificationToken(
            id=token_id,
            user_id=user_id,
            token_hash=ctx.secrets.digest("email_verification", token),
            expires_at=now + ctx.options.email_verification_ttl,
            created_at=now,
        )
    )
    return token


async def send_token(ctx: ControlPlane, email: str, token: str) -> None:
    await ctx.deliver("email_verification", lambda: ctx.mailer.send_email_verification(email, token))


@router.post("/v1/auth/verify-email/request", status_code=202)
async def request_verification(
    background: BackgroundTasks,
    user: Annotated[CurrentUser, Depends(current_user_ungated)],
    ctx: Annotated[ControlPlane, Depends(get_context)],
    meta: Annotated[RequestMeta, Depends(get_meta)],
) -> dict:
    await throttle.enforce(
        ctx, [("verify_request_user", str(user.user_id), ctx.options.verification_request_per_user)]
    )
    if user.verified_at is None:
        async with ctx.db.transaction() as session:
            token = await issue_token(ctx, session, user.user_id, ctx.clock())
            audit.record(
                session,
                now=ctx.clock(),
                action="user.email_verification_requested",
                target_type="user",
                target_id=user.user_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
            )
        background.add_task(ctx.run_mail_job, lambda: send_token(ctx, user.email, token))
    return {"status": "accepted", "verified": user.verified_at is not None}


@router.post("/v1/auth/verify-email", status_code=204)
async def verify_email(
    body: VerifyEmailRequest,
    ctx: Annotated[ControlPlane, Depends(get_context)],
    meta: Annotated[RequestMeta, Depends(get_meta)],
) -> Response:
    """Single use. Needs no session: the mailed token is the proof."""
    await throttle.enforce(ctx, [("verify_client", meta.client, ctx.options.verification_per_client)])
    invalid = BadRequest("Invalid or expired verification token", code="INVALID_TOKEN")
    token = body.token.get_secret_value()
    token_id = parse_user_token(TokenKind.EMAIL_VERIFICATION, token)
    if token_id is None:
        raise invalid
    async with ctx.db.transaction() as session:
        row = await session.scalar(
            select(EmailVerificationToken).where(EmailVerificationToken.id == token_id)
        )
        now = ctx.clock()
        if not ctx.secrets.matches(
            "email_verification", token, row.token_hash if row else None
        ):
            raise invalid
        claimed = await session.execute(
            update(EmailVerificationToken)
            .where(
                EmailVerificationToken.id == token_id,
                EmailVerificationToken.used_at.is_(None),
                EmailVerificationToken.expires_at > now,
            )
            .values(used_at=now)
        )
        if claimed.rowcount != 1:
            raise invalid
        user = await session.scalar(select(User).where(User.id == row.user_id).with_for_update())
        if user is None or user.status != "active":
            raise invalid
        if user.verified_at is None:
            user.verified_at = now
            audit.record(
                session,
                now=now,
                action="user.email_verified",
                target_type="user",
                target_id=user.id,
                actor_id=user.id,
                request_id=meta.request_id,
            )
    return Response(status_code=204)
