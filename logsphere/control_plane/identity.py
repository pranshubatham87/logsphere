"""Signup, login, sessions and password recovery (blueprint 9A).

Account enumeration: register and forgot-password answer identically for known and
unknown addresses; login uses one error and the same hashing work. Mail problems
happen after the response and are never visible to the caller. Unless
ControlOptions.require_email_verification is on, someone who registers an address and
then logs in with the password they chose can still learn whether it was already taken.

Failed logins are audited for known and unknown addresses alike (same work, so the
timing is the same); only a known account's events are readable, by that user.
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from prometheus_client import Counter
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.common.http import bearer_token
from logsphere.contracts.errors import BadRequest, Conflict, RateLimited, Unauthorized
from logsphere.control_plane import audit, throttle, verification
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.schemas import (
    Email,
    GivenPassword,
    NewPassword,
    RequestModel,
    Token,
)
from logsphere.control_plane.security import TokenKind, new_user_token, parse_user_token
from logsphere.control_plane.sessions import (
    CurrentUser,
    authenticate_access_token,
    current_user_ungated,
)
from logsphere.control_plane.tables import (
    Member,
    MfaChallenge,
    Organization,
    PasswordResetToken,
    PersonalAccessToken,
    RefreshToken,
    User,
    UserMfa,
    UserSession,
)

router = APIRouter()

LOGIN_FAILURES = Counter("logsphere_control_login_failures_total", "Failed logins")
REFRESH_REUSE = Counter(
    "logsphere_control_refresh_reuse_total", "Refresh tokens presented more than once"
)

_BAD_LOGIN = "Invalid email or password"
_BAD_REFRESH = "Invalid or expired refresh token"


class RegisterRequest(RequestModel):
    email: Email
    password: NewPassword


class LoginRequest(RequestModel):
    email: Email
    password: GivenPassword


class RefreshRequest(RequestModel):
    refresh_token: Token


class LogoutRequest(RequestModel):
    refresh_token: Token | None = None


class ForgotPasswordRequest(RequestModel):
    email: Email


class ResetPasswordRequest(RequestModel):
    token: Token
    password: NewPassword


def _accepted(message: str) -> dict:
    return {"status": "accepted", "message": message}


@router.post("/v1/auth/register", status_code=202)
async def register(
    body: RegisterRequest,
    background: BackgroundTasks,
    ctx: Annotated[ControlPlane, Depends(get_context)],
    meta: Annotated[RequestMeta, Depends(get_meta)],
) -> dict:
    await throttle.enforce(
        ctx, [("register_client", meta.client, ctx.options.register_per_client)]
    )
    # Hash before looking the address up: both outcomes cost the same.
    password_hash = await ctx.passwords.hash(body.password.get_secret_value())
    created = False
    verification_token: str | None = None
    try:
        async with ctx.db.transaction() as session:
            if await session.scalar(select(User.id).where(User.email == body.email)) is None:
                user_id = uuid4()
                session.add(
                    User(
                        id=user_id,
                        email=body.email,
                        password_hash=password_hash,
                        created_at=ctx.clock(),
                    )
                )
                if ctx.options.require_email_verification:
                    await session.flush()
                    verification_token = await verification.issue_token(
                        ctx, session, user_id, ctx.clock()
                    )
                audit.record(
                    session,
                    now=ctx.clock(),
                    action="user.registered",
                    target_type="user",
                    target_id=user_id,
                    actor_id=user_id,
                    request_id=meta.request_id,
                )
                created = True
    except Conflict:
        created = False  # registered concurrently
    if not created:
        background.add_task(ctx.run_mail_job, lambda: _mail_account_exists(ctx, body.email))
    elif verification_token is not None:
        background.add_task(
            ctx.run_mail_job, lambda: verification.send_token(ctx, body.email, verification_token)
        )
    return _accepted("If this address was not registered yet, you can now sign in")


async def _mail_account_exists(ctx: ControlPlane, email: str) -> None:
    """After the response, so the answer stays uniform. Past the per-address limit the
    mail is skipped: the owner's inbox cannot be flooded through this route."""
    try:
        await throttle.enforce(
            ctx, [("account_exists_mail", email, ctx.options.account_exists_mail_per_email)]
        )
    except RateLimited:
        return
    await ctx.deliver("account_exists", lambda: ctx.mailer.send_account_exists(email))


def _issue_tokens(
    ctx: ControlPlane, session: AsyncSession, login: UserSession
) -> dict:
    """Set a new access token on login and add a new refresh token."""
    now = ctx.clock()
    _, access = new_user_token(TokenKind.ACCESS, login.id)
    refresh_id, refresh = new_user_token(TokenKind.REFRESH)
    login.access_hash = ctx.secrets.digest("access", access)
    login.access_expires_at = min(now + ctx.options.access_token_ttl, login.expires_at)
    session.add(
        RefreshToken(
            id=refresh_id,
            session_id=login.id,
            token_hash=ctx.secrets.digest("refresh", refresh),
            created_at=now,
        )
    )
    return {
        "token_type": "Bearer",
        "access_token": access,
        "refresh_token": refresh,
        "expires_in": int((login.access_expires_at - now).total_seconds()),
    }


async def start_session(
    ctx: ControlPlane, session: AsyncSession, user_id: UUID, meta: RequestMeta, method: str
) -> dict:
    """Create a login for the user inside the caller's transaction and return its tokens."""
    options = ctx.options
    now = ctx.clock()
    await session.execute(
        delete(UserSession).where(UserSession.user_id == user_id, UserSession.expires_at <= now)
    )
    surplus = (
        await session.scalars(
            select(UserSession.id)
            .where(UserSession.user_id == user_id)
            .order_by(UserSession.created_at.desc(), UserSession.id)
            .offset(options.max_sessions_per_user - 1)
        )
    ).all()
    if surplus:
        await session.execute(delete(UserSession).where(UserSession.id.in_(surplus)))
    new_login = UserSession(
        id=uuid4(),
        user_id=user_id,
        access_hash="",
        access_expires_at=now,
        expires_at=now + options.session_ttl,
        rotations=0,
        created_at=now,
    )
    session.add(new_login)
    await session.flush()
    tokens = _issue_tokens(ctx, session, new_login)
    audit.record(
        session,
        now=now,
        action="user.login",
        target_type="session",
        target_id=new_login.id,
        actor_id=user_id,
        request_id=meta.request_id,
        details={"method": method},
    )
    return tokens


async def record_login_failure(
    ctx: ControlPlane, user_id: UUID | None, meta: RequestMeta, action: str = "user.login_failed"
) -> None:
    """One audit row per failed attempt, written in its own transaction.

    Unknown addresses get a row too (without the address), so a failure costs the same
    whether or not the account exists.
    """
    LOGIN_FAILURES.inc()
    async with ctx.db.transaction() as session:
        audit.record(
            session,
            now=ctx.clock(),
            action=action,
            target_type="user",
            target_id=user_id if user_id is not None else "unknown",
            actor_id=user_id,
            request_id=meta.request_id,
        )


@router.post("/v1/auth/login")
async def login(
    body: LoginRequest,
    ctx: Annotated[ControlPlane, Depends(get_context)],
    meta: Annotated[RequestMeta, Depends(get_meta)],
) -> dict:
    """Password step. For a user with MFA the answer is a short-lived challenge
    (``mfa_required``), to be completed at /v1/auth/mfa/verify; otherwise the tokens."""
    options = ctx.options
    pair = f"{meta.client}\x00{body.email}"
    await throttle.enforce(
        ctx,
        [
            ("login_client", meta.client, options.login_per_client),
            ("login_pair", pair, options.login_per_client_and_email),
            ("login_email", body.email, options.login_per_email),
        ],
    )
    async with ctx.db.read() as session:
        found = (
            await session.execute(
                select(User.id, User.password_hash).where(User.email == body.email)
            )
        ).first()
    verified = await ctx.passwords.verify(
        found.password_hash if found else None, body.password.get_secret_value()
    )
    if not verified:
        await record_login_failure(ctx, found.id if found else None, meta)
        raise Unauthorized(_BAD_LOGIN)

    try:
        async with ctx.db.transaction() as session:
            user = await session.scalar(
                select(User).where(User.id == found.id).with_for_update()
            )
            # A password reset may have finished while the old password was being verified.
            if user is None or user.status != "active" or user.password_hash != found.password_hash:
                raise Unauthorized(_BAD_LOGIN)
            now = ctx.clock()
            has_mfa = await session.scalar(
                select(UserMfa.user_id).where(
                    UserMfa.user_id == user.id, UserMfa.confirmed_at.is_not(None)
                )
            )
            if has_mfa is not None:
                # Only the newest challenge works.
                await session.execute(delete(MfaChallenge).where(MfaChallenge.user_id == user.id))
                challenge_id, challenge = new_user_token(TokenKind.MFA_CHALLENGE)
                session.add(
                    MfaChallenge(
                        id=challenge_id,
                        user_id=user.id,
                        token_hash=ctx.secrets.digest("mfa_challenge", challenge),
                        expires_at=now + options.mfa_challenge_ttl,
                        created_at=now,
                    )
                )
                return {
                    "mfa_required": True,
                    "challenge_token": challenge,
                    "expires_in": int(options.mfa_challenge_ttl.total_seconds()),
                }
            tokens = await start_session(ctx, session, user.id, meta, "password")
            await throttle.clear(
                session,
                [
                    throttle.bucket_key(ctx, "login_pair", pair),
                    throttle.bucket_key(ctx, "login_email", body.email),
                ],
            )
    except Unauthorized:
        await record_login_failure(ctx, found.id, meta)
        raise
    return tokens


async def revoke_personal_tokens(session: AsyncSession, user_id: UUID, now) -> None:
    await session.execute(
        update(PersonalAccessToken)
        .where(PersonalAccessToken.user_id == user_id, PersonalAccessToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


async def _revoke_sessions(session: AsyncSession, condition, now) -> None:
    await session.execute(
        update(UserSession).where(condition, UserSession.revoked_at.is_(None)).values(revoked_at=now)
    )


async def _matching_refresh_token(
    ctx: ControlPlane, session: AsyncSession, token: str
) -> RefreshToken:
    token_id = parse_user_token(TokenKind.REFRESH, token)
    row = None
    if token_id is not None:
        row = await session.scalar(select(RefreshToken).where(RefreshToken.id == token_id))
    # A wrong secret must not revoke anything: knowing an id is not holding the token.
    if not ctx.secrets.matches("refresh", token, row.token_hash if row else None):
        raise Unauthorized(_BAD_REFRESH)
    return row


@router.post("/v1/auth/refresh")
async def refresh(
    body: RefreshRequest,
    ctx: Annotated[ControlPlane, Depends(get_context)],
    meta: Annotated[RequestMeta, Depends(get_meta)],
) -> dict:
    """Rotate. Presenting a used refresh token revokes the whole session.

    A client that retries a refresh whose response it lost is also signed out.
    """
    tokens: dict | None = None
    async with ctx.db.transaction() as session:
        row = await _matching_refresh_token(ctx, session, body.refresh_token.get_secret_value())
        now = ctx.clock()
        claimed = await session.execute(
            update(RefreshToken)
            .where(RefreshToken.id == row.id, RefreshToken.used_at.is_(None))
            .values(used_at=now)
            .execution_options(synchronize_session=False)
        )
        login_row = await session.scalar(
            select(UserSession).where(UserSession.id == row.session_id).with_for_update()
        )
        if claimed.rowcount != 1:
            if login_row is not None and login_row.revoked_at is None:
                REFRESH_REUSE.inc()
                login_row.revoked_at = now
                audit.record(
                    session,
                    now=now,
                    action="session.refresh_reuse_detected",
                    target_type="session",
                    target_id=login_row.id,
                    actor_id=login_row.user_id,
                    request_id=meta.request_id,
                )
            # Fall through so the revocation commits; the error is raised below.
        else:
            status = None
            if login_row is not None:
                status = await session.scalar(
                    select(User.status).where(User.id == login_row.user_id)
                )
            if (
                login_row is None
                or login_row.revoked_at is not None
                or login_row.expires_at <= now
                or login_row.rotations >= ctx.options.max_rotations_per_session
                or status != "active"
            ):
                raise Unauthorized(_BAD_REFRESH)
            login_row.rotations += 1
            tokens = _issue_tokens(ctx, session, login_row)
    if tokens is None:
        raise Unauthorized(_BAD_REFRESH)
    return tokens


@router.post("/v1/auth/logout", status_code=204)
async def logout(
    request: Request,
    ctx: Annotated[ControlPlane, Depends(get_context)],
    meta: Annotated[RequestMeta, Depends(get_meta)],
    body: LogoutRequest | None = None,
) -> Response:
    """End the session of the bearer access token, or of the given refresh token."""
    refresh_token = body.refresh_token.get_secret_value() if body and body.refresh_token else None
    access_token = None if refresh_token else bearer_token(request)
    async with ctx.db.transaction() as session:
        now = ctx.clock()
        if refresh_token:
            row = await _matching_refresh_token(ctx, session, refresh_token)
            session_id = row.session_id
        else:
            session_id = (
                await authenticate_access_token(session, ctx.secrets, access_token, now)
            ).session_id
        login_row = await session.scalar(select(UserSession).where(UserSession.id == session_id))
        if login_row is not None and login_row.revoked_at is None:
            login_row.revoked_at = now
            audit.record(
                session,
                now=now,
                action="user.logout",
                target_type="session",
                target_id=session_id,
                actor_id=login_row.user_id,
                request_id=meta.request_id,
            )
    return Response(status_code=204)


async def _start_password_reset(ctx: ControlPlane, email: str, request_id: str) -> None:
    async with ctx.db.transaction() as session:
        user = await session.scalar(
            select(User).where(User.email == email, User.status == "active").with_for_update()
        )
        if user is None:
            return
        now = ctx.clock()
        # Only the newest link works.
        await session.execute(
            delete(PasswordResetToken).where(PasswordResetToken.user_id == user.id)
        )
        token_id, token = new_user_token(TokenKind.RESET)
        session.add(
            PasswordResetToken(
                id=token_id,
                user_id=user.id,
                token_hash=ctx.secrets.digest("reset", token),
                expires_at=now + ctx.options.reset_token_ttl,
                created_at=now,
            )
        )
        audit.record(
            session,
            now=now,
            action="user.password_reset_requested",
            target_type="user",
            target_id=user.id,
            request_id=request_id,
        )
    # Sent only after the token is durable; transient failures are retried, not the whole job.
    await ctx.deliver("password_reset", lambda: ctx.mailer.send_password_reset(email, token))


@router.post("/v1/auth/forgot-password", status_code=202)
async def forgot_password(
    body: ForgotPasswordRequest,
    background: BackgroundTasks,
    ctx: Annotated[ControlPlane, Depends(get_context)],
    meta: Annotated[RequestMeta, Depends(get_meta)],
) -> dict:
    await throttle.enforce(
        ctx,
        [
            ("forgot_client", meta.client, ctx.options.forgot_per_client),
            ("forgot_email", body.email, ctx.options.forgot_per_email),
        ],
    )
    # All account-dependent work happens after the response.
    background.add_task(
        ctx.run_mail_job, lambda: _start_password_reset(ctx, body.email, meta.request_id)
    )
    return _accepted("If the address has an account, a reset link has been sent")


@router.post("/v1/auth/reset-password", status_code=204)
async def reset_password(
    body: ResetPasswordRequest,
    ctx: Annotated[ControlPlane, Depends(get_context)],
    meta: Annotated[RequestMeta, Depends(get_meta)],
) -> Response:
    """Single use. Signs the user out everywhere: sessions and personal access tokens."""
    await throttle.enforce(ctx, [("reset_client", meta.client, ctx.options.reset_per_client)])
    invalid = BadRequest("Invalid or expired reset token", code="INVALID_TOKEN")
    token = body.token.get_secret_value()
    token_id = parse_user_token(TokenKind.RESET, token)
    if token_id is None:
        raise invalid
    async with ctx.db.read() as session:
        row = await session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.id == token_id)
        )
    if not ctx.secrets.matches("reset", token, row.token_hash if row else None):
        raise invalid
    # Hash outside the transaction; only holders of a real token reach this.
    password_hash = await ctx.passwords.hash(body.password.get_secret_value())
    async with ctx.db.transaction() as session:
        user = await session.scalar(select(User).where(User.id == row.user_id).with_for_update())
        now = ctx.clock()
        claimed = await session.execute(
            update(PasswordResetToken)
            .where(
                PasswordResetToken.id == token_id,
                PasswordResetToken.used_at.is_(None),
                PasswordResetToken.expires_at > now,
            )
            .values(used_at=now)
        )
        if claimed.rowcount != 1 or user is None or user.status != "active":
            raise invalid
        user.password_hash = password_hash
        await _revoke_sessions(session, UserSession.user_id == user.id, now)
        await revoke_personal_tokens(session, user.id, now)
        await throttle.clear(
            session,
            [
                throttle.bucket_key(ctx, "login_email", user.email),
                throttle.bucket_key(ctx, "login_pair", f"{meta.client}\x00{user.email}"),
            ],
        )
        audit.record(
            session,
            now=now,
            action="user.password_reset",
            target_type="user",
            target_id=user.id,
            actor_id=user.id,
            request_id=meta.request_id,
        )
    return Response(status_code=204)


@router.get("/v1/users/me")
async def me(
    user: Annotated[CurrentUser, Depends(current_user_ungated)],
    ctx: Annotated[ControlPlane, Depends(get_context)],
) -> dict:
    async with ctx.db.read() as session:
        mfa_enabled = await session.scalar(
            select(UserMfa.user_id).where(
                UserMfa.user_id == user.user_id, UserMfa.confirmed_at.is_not(None)
            )
        )
        rows = (
            await session.execute(
                select(Organization.id, Organization.name, Member.role)
                .join(Member, Member.organization_id == Organization.id)
                .where(Member.user_id == user.user_id)
                .order_by(Organization.created_at, Organization.id)
                .limit(200)
            )
        ).all()
    return {
        "id": user.user_id,
        "email": user.email,
        "created_at": user.created_at,
        "email_verified": user.verified_at is not None,
        "mfa_enabled": mfa_enabled is not None,
        "organizations": [{"id": r.id, "name": r.name, "role": r.role} for r in rows],
    }
