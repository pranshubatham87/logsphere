"""TOTP multi-factor authentication (RFC 6238).

* Enrollment: ``enroll`` returns the secret once; MFA protects login only after
  ``confirm`` proves a code from the authenticator and returns the recovery codes
  (shown once, stored only as keyed hashes, each usable once).
* Login: after the correct password a user with MFA gets a short-lived challenge
  token instead of a session; ``verify`` exchanges challenge and code for the tokens.
* A code is accepted within one 30 second step either side of now, and never twice:
  the last accepted step is stored and advanced with one conditional UPDATE, so
  concurrent submissions of one code cannot both win.
* Attempts are limited per user and per client in the metadata database (shared by
  all instances), and a challenge allows a few attempts only.
* Secrets are stored Fernet-encrypted under a key derived by HKDF from the server
  secret key. If they cannot be decrypted (the key changed) MFA fails closed.
* Disabling or regenerating recovery codes needs a current code.
"""

from __future__ import annotations

import re
import secrets
from typing import Annotated
from uuid import UUID, uuid4

import structlog
from fastapi import APIRouter, Depends, Response
from pydantic import AfterValidator, SecretStr
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.contracts.errors import BadRequest, Conflict, Unauthorized
from logsphere.control_plane import audit, throttle, totp
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.identity import (
    _revoke_sessions,
    revoke_personal_tokens,
    start_session,
)
from logsphere.control_plane.schemas import RequestModel, Token
from logsphere.control_plane.security import TokenKind, new_user_token, parse_user_token
from logsphere.control_plane.sessions import CurrentUser, current_user_ungated
from logsphere.control_plane.tables import (
    MfaChallenge,
    RecoveryCode,
    User,
    UserMfa,
    UserSession,
)

logger = structlog.get_logger("logsphere.control_plane.mfa")

router = APIRouter()

_BAD_CODE = "Invalid code"
_BAD_CHALLENGE = "Invalid or expired code"
RECOVERY_BYTES = 8  # 64 bits per code, shown as four groups of four hex digits


def _code(value: SecretStr) -> SecretStr:
    if not 1 <= len(value.get_secret_value()) <= 64:
        raise ValueError("invalid code length")
    return value


Code = Annotated[SecretStr, AfterValidator(_code)]


class CodeRequest(RequestModel):
    code: Code


class VerifyRequest(RequestModel):
    challenge_token: Token
    code: Code


Authed = Annotated[CurrentUser, Depends(current_user_ungated)]
Ctx = Annotated[ControlPlane, Depends(get_context)]
Meta = Annotated[RequestMeta, Depends(get_meta)]


def _normalize_recovery(value: str) -> str:
    return re.sub(r"[\s-]", "", value).lower()


def _new_recovery_codes(count: int) -> list[str]:
    codes = []
    for _ in range(count):
        raw = secrets.token_hex(RECOVERY_BYTES)
        codes.append("-".join(raw[i : i + 4] for i in range(0, len(raw), 4)))
    return codes


async def _store_recovery_codes(ctx: ControlPlane, session: AsyncSession, user_id: UUID) -> list[str]:
    """Replace the user's recovery codes. Returns the plaintext codes (shown once)."""
    await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    codes = _new_recovery_codes(ctx.options.mfa_recovery_codes)
    now = ctx.clock()
    for code in codes:
        session.add(
            RecoveryCode(
                id=uuid4(),
                user_id=user_id,
                code_hash=ctx.secrets.digest("recovery", _normalize_recovery(code)),
                created_at=now,
            )
        )
    return codes


async def check_code(
    ctx: ControlPlane,
    session: AsyncSession,
    user_id: UUID,
    mfa: UserMfa,
    code: str,
    *,
    allow_recovery: bool = True,
) -> str | None:
    """Consume a TOTP or recovery code. Returns "totp", "recovery" or None.

    A TOTP step is claimed with a conditional UPDATE (compare and set), so two requests
    carrying the same code cannot both succeed, on SQLite and on PostgreSQL alike.
    """
    now = ctx.clock()
    code = code.strip()
    compact = code.replace(" ", "")
    if totp.looks_like_code(compact):
        raw = ctx.secret_box.decrypt(mfa.secret_encrypted)
        if raw is None:
            logger.error("mfa_secret_undecryptable")  # the server secret key changed
            return None
        step = totp.match_step(
            raw, compact, now.timestamp(), after_step=mfa.last_used_step
        )
        if step is None:
            return None
        claimed = await session.execute(
            update(UserMfa)
            .where(
                UserMfa.user_id == user_id,
                (UserMfa.last_used_step.is_(None)) | (UserMfa.last_used_step < step),
            )
            .values(last_used_step=step)
            .execution_options(synchronize_session=False)
        )
        return "totp" if claimed.rowcount == 1 else None
    if not allow_recovery:
        return None
    used = await session.execute(
        update(RecoveryCode)
        .where(
            RecoveryCode.user_id == user_id,
            RecoveryCode.code_hash == ctx.secrets.digest("recovery", _normalize_recovery(code)),
            RecoveryCode.used_at.is_(None),
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    return "recovery" if used.rowcount == 1 else None


async def _remaining_recovery(session: AsyncSession, user_id: UUID) -> int:
    return await session.scalar(
        select(func.count())
        .select_from(RecoveryCode)
        .where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None))
    )


async def _audit_failure(
    ctx: ControlPlane, user_id: UUID, meta: RequestMeta, action: str
) -> None:
    async with ctx.db.transaction() as session:
        audit.record(
            session,
            now=ctx.clock(),
            action=action,
            target_type="user",
            target_id=user_id,
            actor_id=user_id,
            request_id=meta.request_id,
        )


async def _locked_mfa(session: AsyncSession, user_id: UUID) -> UserMfa | None:
    # Same order everywhere: the user row first, then the MFA row.
    await session.execute(select(User.id).where(User.id == user_id).with_for_update())
    return await session.scalar(select(UserMfa).where(UserMfa.user_id == user_id))


@router.get("/v1/auth/mfa")
async def mfa_status(user: Authed, ctx: Ctx) -> dict:
    async with ctx.db.read() as session:
        mfa = await session.scalar(select(UserMfa).where(UserMfa.user_id == user.user_id))
        remaining = await _remaining_recovery(session, user.user_id)
    enabled = mfa is not None and mfa.confirmed_at is not None
    return {
        "enabled": enabled,
        "enrollment_pending": mfa is not None and not enabled,
        "recovery_codes_remaining": remaining if enabled else 0,
        "required": ctx.options.require_mfa_for_admins,
    }


@router.post("/v1/auth/mfa/enroll")
async def enroll(user: Authed, ctx: Ctx, meta: Meta) -> dict:
    """Start (or restart, while unconfirmed) enrollment. The secret is shown only here."""
    await throttle.enforce(
        ctx, [("mfa_enroll_user", str(user.user_id), ctx.options.mfa_enroll_per_user)]
    )
    secret = totp.new_secret()
    async with ctx.db.transaction() as session:
        existing = await _locked_mfa(session, user.user_id)
        if existing is not None and existing.confirmed_at is not None:
            raise Conflict("Multi-factor authentication is already enabled", code="MFA_ENABLED")
        if existing is not None:
            await session.delete(existing)
            await session.flush()
        now = ctx.clock()
        session.add(
            UserMfa(
                user_id=user.user_id,
                secret_encrypted=ctx.secret_box.encrypt(secret),
                created_at=now,
            )
        )
        audit.record(
            session,
            now=now,
            action="mfa.enrollment_started",
            target_type="user",
            target_id=user.user_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
        )
    return {
        "secret": totp.encode_secret(secret),
        "otpauth_uri": totp.provisioning_uri(secret, user.email, ctx.options.mfa_issuer),
        "digits": totp.DEFAULT_DIGITS,
        "period_seconds": totp.DEFAULT_STEP_SECONDS,
    }


@router.post("/v1/auth/mfa/confirm")
async def confirm(body: CodeRequest, user: Authed, ctx: Ctx, meta: Meta) -> dict:
    """Prove the authenticator works; turns MFA on and returns the recovery codes once."""
    await throttle.enforce(
        ctx, [("mfa_user", str(user.user_id), ctx.options.mfa_attempts_per_user)]
    )
    codes: list[str] | None = None
    async with ctx.db.transaction() as session:
        mfa = await _locked_mfa(session, user.user_id)
        if mfa is None:
            raise Conflict("Start enrollment first", code="MFA_NOT_STARTED")
        if mfa.confirmed_at is not None:
            raise Conflict("Multi-factor authentication is already enabled", code="MFA_ENABLED")
        if await check_code(
            ctx, session, user.user_id, mfa, body.code.get_secret_value(), allow_recovery=False
        ):
            now = ctx.clock()
            mfa.confirmed_at = now
            # Sessions opened before MFA existed (stolen, shared browser) end; this one stays.
            await _revoke_sessions(
                session, (UserSession.user_id == user.user_id) & (UserSession.id != user.session_id), now
            )
            codes = await _store_recovery_codes(ctx, session, user.user_id)
            audit.record(
                session,
                now=ctx.clock(),
                action="mfa.enabled",
                target_type="user",
                target_id=user.user_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
            )
    if codes is None:
        await _audit_failure(ctx, user.user_id, meta, "mfa.confirm_failed")
        raise BadRequest(_BAD_CODE, code="INVALID_CODE")
    return {"enabled": True, "recovery_codes": codes}


@router.post("/v1/auth/mfa/disable", status_code=204)
async def disable(body: CodeRequest, user: Authed, ctx: Ctx, meta: Meta) -> Response:
    """Needs a current code (or an unused recovery code)."""
    await throttle.enforce(
        ctx, [("mfa_user", str(user.user_id), ctx.options.mfa_attempts_per_user)]
    )
    done = False
    async with ctx.db.transaction() as session:
        mfa = await _locked_mfa(session, user.user_id)
        if mfa is None or mfa.confirmed_at is None:
            raise Conflict("Multi-factor authentication is not enabled", code="MFA_NOT_ENABLED")
        if await check_code(ctx, session, user.user_id, mfa, body.code.get_secret_value()):
            await session.delete(mfa)
            await revoke_personal_tokens(session, user.user_id, ctx.clock())
            await session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.user_id))
            await session.execute(delete(MfaChallenge).where(MfaChallenge.user_id == user.user_id))
            audit.record(
                session,
                now=ctx.clock(),
                action="mfa.disabled",
                target_type="user",
                target_id=user.user_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
            )
            done = True
    if not done:
        await _audit_failure(ctx, user.user_id, meta, "mfa.disable_failed")
        raise BadRequest(_BAD_CODE, code="INVALID_CODE")
    return Response(status_code=204)


@router.post("/v1/auth/mfa/recovery-codes")
async def regenerate_recovery_codes(body: CodeRequest, user: Authed, ctx: Ctx, meta: Meta) -> dict:
    """New recovery codes; the old ones stop working. Needs a current code."""
    await throttle.enforce(
        ctx, [("mfa_user", str(user.user_id), ctx.options.mfa_attempts_per_user)]
    )
    codes: list[str] | None = None
    async with ctx.db.transaction() as session:
        mfa = await _locked_mfa(session, user.user_id)
        if mfa is None or mfa.confirmed_at is None:
            raise Conflict("Multi-factor authentication is not enabled", code="MFA_NOT_ENABLED")
        if await check_code(ctx, session, user.user_id, mfa, body.code.get_secret_value()):
            codes = await _store_recovery_codes(ctx, session, user.user_id)
            audit.record(
                session,
                now=ctx.clock(),
                action="mfa.recovery_codes_regenerated",
                target_type="user",
                target_id=user.user_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
            )
    if codes is None:
        await _audit_failure(ctx, user.user_id, meta, "mfa.recovery_failed")
        raise BadRequest(_BAD_CODE, code="INVALID_CODE")
    return {"recovery_codes": codes}


@router.post("/v1/auth/mfa/verify")
async def verify(body: VerifyRequest, ctx: Ctx, meta: Meta) -> dict:
    """Second login step: the challenge from /v1/auth/login plus a code."""
    options = ctx.options
    await throttle.enforce(ctx, [("mfa_client", meta.client, options.mfa_attempts_per_client)])
    challenge = body.challenge_token.get_secret_value()
    challenge_id = parse_user_token(TokenKind.MFA_CHALLENGE, challenge)
    if challenge_id is None:
        raise Unauthorized(_BAD_CHALLENGE)
    async with ctx.db.read() as session:
        row = await session.scalar(select(MfaChallenge).where(MfaChallenge.id == challenge_id))
    if not ctx.secrets.matches("mfa_challenge", challenge, row.token_hash if row else None):
        raise Unauthorized(_BAD_CHALLENGE)
    # Shared by all instances, and checked before any code is tried.
    await throttle.enforce(ctx, [("mfa_user", str(row.user_id), options.mfa_attempts_per_user)])

    tokens: dict | None = None
    async with ctx.db.transaction() as session:
        user = await session.scalar(select(User).where(User.id == row.user_id).with_for_update())
        now = ctx.clock()
        # Count this attempt on the challenge first; a few wrong codes end it.
        counted = await session.execute(
            update(MfaChallenge)
            .where(
                MfaChallenge.id == challenge_id,
                MfaChallenge.used_at.is_(None),
                MfaChallenge.expires_at > now,
                MfaChallenge.attempts < options.mfa_challenge_max_attempts,
            )
            .values(attempts=MfaChallenge.attempts + 1)
            .execution_options(synchronize_session=False)
        )
        mfa = await session.scalar(select(UserMfa).where(UserMfa.user_id == row.user_id))
        method = None
        if (
            counted.rowcount == 1
            and user is not None
            and user.status == "active"
            and mfa is not None
            and mfa.confirmed_at is not None
        ):
            method = await check_code(
                ctx, session, row.user_id, mfa, body.code.get_secret_value()
            )
        if method is not None:
            used = await session.execute(
                update(MfaChallenge)
                .where(MfaChallenge.id == challenge_id, MfaChallenge.used_at.is_(None))
                .values(used_at=now)
                .execution_options(synchronize_session=False)
            )
            if used.rowcount != 1:
                method = None  # two submissions raced; only one login per challenge
        if method is not None:
            tokens = await start_session(ctx, session, row.user_id, meta, f"mfa_{method}")
            await throttle.clear(
                session,
                [
                    throttle.bucket_key(ctx, "mfa_user", str(row.user_id)),
                    throttle.bucket_key(ctx, "login_email", user.email),
                    throttle.bucket_key(ctx, "login_pair", f"{meta.client}\x00{user.email}"),
                ],
            )
            if method == "recovery":
                audit.record(
                    session,
                    now=now,
                    action="mfa.recovery_code_used",
                    target_type="user",
                    target_id=row.user_id,
                    actor_id=row.user_id,
                    request_id=meta.request_id,
                    details={"remaining": await _remaining_recovery(session, row.user_id)},
                )
        else:
            # Committed with the attempt count (the transaction does not raise).
            audit.record(
                session,
                now=now,
                action="mfa.verification_failed",
                target_type="user",
                target_id=row.user_id,
                actor_id=row.user_id,
                request_id=meta.request_id,
            )
    if tokens is None:
        raise Unauthorized(_BAD_CHALLENGE)
    return tokens
