"""Organizations, members and invitations.

Invariant: an organization always has at least one owner. Every membership change
locks the organization row (SQLite: the whole write lock) before reading roles.
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Response
from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.contracts.errors import BadRequest, Conflict, Forbidden, NotFound
from logsphere.contracts.models import Role
from logsphere.control_plane import audit, throttle
from logsphere.control_plane.access import cap_role, has_role, require_member
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.plans import DEFAULT_PLAN_ID, PLANS
from logsphere.control_plane.schemas import Email, Name, PageLimit, PageOffset, RequestModel, Token
from logsphere.control_plane.security import TokenKind, new_user_token, parse_user_token
from logsphere.control_plane.sessions import CurrentUser, current_actor, current_user
from logsphere.control_plane.tables import (
    Invitation,
    Member,
    Organization,
    PersonalAccessToken,
    User,
)

router = APIRouter()

# Session or personal access token (scoped by access.py).
Authed = Annotated[CurrentUser, Depends(current_actor)]
# A user session only: account-level actions are not available to tokens.
SessionUser = Annotated[CurrentUser, Depends(current_user)]
Ctx = Annotated[ControlPlane, Depends(get_context)]
Meta = Annotated[RequestMeta, Depends(get_meta)]


class OrganizationRequest(RequestModel):
    name: Name


class InvitationRequest(RequestModel):
    email: Email
    role: Role = Role.MEMBER


class RoleRequest(RequestModel):
    role: Role


class AcceptInvitationRequest(RequestModel):
    token: Token


def require_verified_email(ctx: ControlPlane, user: CurrentUser) -> None:
    if ctx.options.require_email_verification and user.verified_at is None:
        raise Forbidden("Verify your email address first", code="EMAIL_NOT_VERIFIED")


def _organization(row: Organization, role: Role | str) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "plan_id": row.plan_id,
        "status": row.status,
        "created_at": row.created_at,
        "role": role,
    }


def _in_scope(user: CurrentUser, column) -> list:
    """Lists of a personal access token show only its organization."""
    return [] if user.scope is None else [column == user.scope.organization_id]


@router.post("/v1/organizations", status_code=201)
async def create_organization(
    body: OrganizationRequest, user: SessionUser, ctx: Ctx, meta: Meta
) -> dict:
    require_verified_email(ctx, user)
    async with ctx.db.transaction() as session:
        # Serializes this user's creations so the limit holds under concurrency.
        await session.execute(select(User.id).where(User.id == user.user_id).with_for_update())
        owned = await session.scalar(
            select(func.count())
            .select_from(Member)
            .where(Member.user_id == user.user_id, Member.role == Role.OWNER.value)
        )
        if owned >= ctx.options.max_organizations_per_user:
            raise Conflict("Organization limit reached", code="LIMIT_REACHED")
        now = ctx.clock()
        organization = Organization(
            id=uuid4(),
            name=body.name,
            plan_id=DEFAULT_PLAN_ID,
            status="active",
            created_at=now,
        )
        session.add(organization)
        await session.flush()
        session.add(
            Member(
                organization_id=organization.id,
                user_id=user.user_id,
                role=Role.OWNER.value,
                created_at=now,
            )
        )
        audit.record(
            session,
            now=now,
            action="organization.created",
            target_type="organization",
            target_id=organization.id,
            organization_id=organization.id,
            actor_id=user.user_id,
            request_id=meta.request_id,
        )
    return _organization(organization, Role.OWNER)


@router.get("/v1/organizations")
async def list_organizations(
    user: Authed,
    ctx: Ctx,
    limit: Annotated[PageLimit, Query()] = 100,
    offset: Annotated[PageOffset, Query()] = 0,
) -> dict:
    async with ctx.db.read() as session:
        rows = (
            await session.execute(
                select(Organization, Member.role)
                .join(Member, Member.organization_id == Organization.id)
                .where(Member.user_id == user.user_id, *_in_scope(user, Organization.id))
                .order_by(Organization.created_at, Organization.id)
                .limit(limit)
                .offset(offset)
            )
        ).all()
    return {"data": [_organization(org, cap_role(Role(role), user.scope)) for org, role in rows]}


@router.get("/v1/organizations/{organization_id}")
async def get_organization(organization_id: UUID, user: Authed, ctx: Ctx) -> dict:
    async with ctx.db.read() as session:
        access = await require_member(session, user, organization_id, Role.VIEWER)
    return _organization(access.organization, access.role)


@router.patch("/v1/organizations/{organization_id}")
async def rename_organization(
    organization_id: UUID, body: OrganizationRequest, user: Authed, ctx: Ctx, meta: Meta
) -> dict:
    async with ctx.db.transaction() as session:
        access = await require_member(
            session, user, organization_id, Role.ADMIN, lock=True
        )
        old = access.organization.name
        access.organization.name = body.name
        audit.record(
            session,
            now=ctx.clock(),
            action="organization.updated",
            target_type="organization",
            target_id=organization_id,
            organization_id=organization_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"old_name": old, "new_name": body.name},
        )
    return _organization(access.organization, access.role)


async def set_plan(ctx: ControlPlane, organization_id: UUID, plan_id: str) -> None:
    """Operator/billing action. Deliberately not exposed to customers."""
    if plan_id not in PLANS:
        raise BadRequest("Unknown plan")
    async with ctx.db.transaction() as session:
        organization = await session.scalar(
            select(Organization).where(Organization.id == organization_id).with_for_update()
        )
        if organization is None:
            raise NotFound("Organization not found")
        old = organization.plan_id
        organization.plan_id = plan_id
        audit.record(
            session,
            now=ctx.clock(),
            action="organization.plan_changed",
            target_type="organization",
            target_id=organization_id,
            organization_id=organization_id,
            details={"old_plan": old, "new_plan": plan_id},
        )


@router.get("/v1/organizations/{organization_id}/members")
async def list_members(
    organization_id: UUID,
    user: Authed,
    ctx: Ctx,
    limit: Annotated[PageLimit, Query()] = 100,
    offset: Annotated[PageOffset, Query()] = 0,
) -> dict:
    async with ctx.db.read() as session:
        await require_member(session, user, organization_id, Role.VIEWER)
        rows = (
            await session.execute(
                select(Member.user_id, User.email, Member.role, Member.created_at)
                .join(User, User.id == Member.user_id)
                .where(Member.organization_id == organization_id)
                .order_by(Member.created_at, Member.user_id)
                .limit(limit)
                .offset(offset)
            )
        ).all()
    return {
        "data": [
            {"user_id": r.user_id, "email": r.email, "role": r.role, "joined_at": r.created_at}
            for r in rows
        ]
    }


async def _target_member(session: AsyncSession, organization_id: UUID, user_id: UUID) -> Member:
    member = await session.scalar(
        select(Member).where(
            Member.organization_id == organization_id, Member.user_id == user_id
        )
    )
    if member is None:
        raise NotFound("Member not found")
    return member


async def _require_another_owner(
    session: AsyncSession, organization_id: UUID, leaving: UUID
) -> None:
    others = await session.scalar(
        select(func.count())
        .select_from(Member)
        .where(
            Member.organization_id == organization_id,
            Member.role == Role.OWNER.value,
            Member.user_id != leaving,
        )
    )
    if others == 0:
        raise Conflict("An organization must keep at least one owner", code="LAST_OWNER")


async def _revoke_invitations_of(
    session: AsyncSession, organization_id: UUID, user_id: UUID, now, *, include_received: bool
) -> None:
    """Cancel pending invitations sent by this user (and, on removal, to this user)."""
    sent = Invitation.invited_by == user_id
    if include_received:
        email = await session.scalar(select(User.email).where(User.id == user_id))
        sent = or_(sent, Invitation.email == email)
    await session.execute(
        update(Invitation)
        .where(
            Invitation.organization_id == organization_id,
            Invitation.accepted_at.is_(None),
            Invitation.revoked_at.is_(None),
            sent,
        )
        .values(revoked_at=now)
    )


@router.patch("/v1/organizations/{organization_id}/members/{user_id}")
async def change_role(
    organization_id: UUID, user_id: UUID, body: RoleRequest, user: Authed, ctx: Ctx, meta: Meta
) -> dict:
    async with ctx.db.transaction() as session:
        actor = await require_member(
            session, user, organization_id, Role.ADMIN, lock=True
        )
        member = await _target_member(session, organization_id, user_id)
        old = Role(member.role)
        if actor.role is not Role.OWNER and Role.OWNER in (old, body.role):
            raise Forbidden("Only an owner can grant or change the owner role")
        if old is Role.OWNER and body.role is not Role.OWNER:
            await _require_another_owner(session, organization_id, user_id)
        if old is not body.role:
            now = ctx.clock()
            member.role = body.role.value
            if not has_role(body.role, old):
                await _revoke_invitations_of(
                    session, organization_id, user_id, now, include_received=False
                )
            audit.record(
                session,
                now=now,
                action="member.role_changed",
                target_type="user",
                target_id=user_id,
                organization_id=organization_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
                details={"old_role": old.value, "new_role": body.role.value},
            )
    return {"user_id": user_id, "role": body.role}


@router.delete("/v1/organizations/{organization_id}/members/{user_id}", status_code=204)
async def remove_member(
    organization_id: UUID, user_id: UUID, user: Authed, ctx: Ctx, meta: Meta
) -> Response:
    """Admins remove members; anyone may leave. API keys belong to projects and stay valid."""
    # A token never "leaves": that would end its creator's membership. It needs admin.
    leaving = user_id == user.user_id and user.scope is None
    async with ctx.db.transaction() as session:
        actor = await require_member(
            session,
            user,
            organization_id,
            Role.VIEWER if leaving else Role.ADMIN,
            lock=True,
        )
        member = await _target_member(session, organization_id, user_id)
        old = Role(member.role)
        if old is Role.OWNER:
            if actor.role is not Role.OWNER:
                raise Forbidden("Only an owner can remove an owner")
            await _require_another_owner(session, organization_id, user_id)
        now = ctx.clock()
        await _revoke_invitations_of(
            session, organization_id, user_id, now, include_received=True
        )
        await session.execute(
            delete(Member).where(
                Member.organization_id == organization_id, Member.user_id == user_id
            )
        )
        # A token must not come back to life if the person is added again.
        await session.execute(
            update(PersonalAccessToken)
            .where(
                PersonalAccessToken.organization_id == organization_id,
                PersonalAccessToken.user_id == user_id,
                PersonalAccessToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        audit.record(
            session,
            now=now,
            action="member.removed",
            target_type="user",
            target_id=user_id,
            organization_id=organization_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"old_role": old.value},
        )
    return Response(status_code=204)


def _invitation(row: Invitation) -> dict:
    """The token is never part of a response; it only travels by mail."""
    return {
        "id": row.id,
        "email": row.email,
        "role": row.role,
        "invited_by": row.invited_by,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
    }


@router.post("/v1/organizations/{organization_id}/invitations", status_code=201)
async def create_invitation(
    organization_id: UUID,
    body: InvitationRequest,
    background: BackgroundTasks,
    user: Authed,
    ctx: Ctx,
    meta: Meta,
) -> dict:
    require_verified_email(ctx, user)
    # Authorize first so outsiders cannot use up another organization's allowance.
    async with ctx.db.read() as session:
        await require_member(session, user, organization_id, Role.ADMIN)
    await throttle.enforce(
        ctx,
        [("invitation_org", str(organization_id), ctx.options.invitations_per_organization)],
    )
    async with ctx.db.transaction() as session:
        actor = await require_member(
            session, user, organization_id, Role.ADMIN, lock=True
        )
        if body.role is Role.OWNER and actor.role is not Role.OWNER:
            raise Forbidden("Only an owner can invite an owner")
        already = await session.scalar(
            select(Member.user_id)
            .join(User, User.id == Member.user_id)
            .where(Member.organization_id == organization_id, User.email == body.email)
        )
        if already is not None:
            raise Conflict("This address already belongs to a member")
        now = ctx.clock()
        if actor.role is not Role.OWNER:
            owner_invitation = await session.scalar(
                select(Invitation.id)
                .where(
                    Invitation.organization_id == organization_id,
                    Invitation.email == body.email,
                    Invitation.role == Role.OWNER.value,
                    Invitation.accepted_at.is_(None),
                    Invitation.revoked_at.is_(None),
                    Invitation.expires_at > now,
                )
                .limit(1)
            )
            if owner_invitation is not None:
                raise Forbidden("Only an owner can replace an owner invitation")
        # Replace earlier invitations to the address and drop expired ones.
        await session.execute(
            delete(Invitation).where(
                Invitation.organization_id == organization_id,
                Invitation.accepted_at.is_(None),
                or_(Invitation.email == body.email, Invitation.expires_at <= now),
            )
        )
        pending = await session.scalar(
            select(func.count())
            .select_from(Invitation)
            .where(
                Invitation.organization_id == organization_id,
                Invitation.accepted_at.is_(None),
                Invitation.revoked_at.is_(None),
            )
        )
        if pending >= ctx.options.max_pending_invitations:
            raise Conflict("Too many pending invitations", code="LIMIT_REACHED")
        invitation_id, token = new_user_token(TokenKind.INVITATION)
        invitation = Invitation(
            id=invitation_id,
            organization_id=organization_id,
            email=body.email,
            role=body.role.value,
            token_hash=ctx.secrets.digest("invitation", token),
            invited_by=user.user_id,
            created_at=now,
            expires_at=now + ctx.options.invitation_ttl,
        )
        session.add(invitation)
        audit.record(
            session,
            now=now,
            action="invitation.created",
            target_type="invitation",
            target_id=invitation_id,
            organization_id=organization_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"email": body.email, "role": body.role.value},
        )
        organization_name = actor.organization.name
    background.add_task(
        ctx.run_mail_job,
        lambda: _send_invitation(
            ctx, organization_id, invitation_id, body.email, organization_name, token,
            user.user_id, meta.request_id,
        ),
    )
    return _invitation(invitation)


async def _send_invitation(
    ctx: ControlPlane,
    organization_id: UUID,
    invitation_id: UUID,
    email: str,
    organization_name: str,
    token: str,
    actor_id: UUID,
    request_id: str,
) -> None:
    """Deliver with retries. If it cannot be delivered, say so in the organization's
    audit log: admins see it and can invite again, which replaces the invitation."""
    sent = await ctx.deliver(
        "invitation", lambda: ctx.mailer.send_invitation(email, organization_name, token)
    )
    if not sent:
        async with ctx.db.transaction() as session:
            audit.record(
                session,
                now=ctx.clock(),
                action="invitation.delivery_failed",
                target_type="invitation",
                target_id=invitation_id,
                organization_id=organization_id,
                actor_id=actor_id,
                request_id=request_id,
            )


@router.get("/v1/organizations/{organization_id}/invitations")
async def list_invitations(
    organization_id: UUID,
    user: Authed,
    ctx: Ctx,
    limit: Annotated[PageLimit, Query()] = 100,
    offset: Annotated[PageOffset, Query()] = 0,
) -> dict:
    async with ctx.db.read() as session:
        await require_member(session, user, organization_id, Role.ADMIN)
        rows = (
            await session.scalars(
                select(Invitation)
                .where(
                    Invitation.organization_id == organization_id,
                    Invitation.accepted_at.is_(None),
                    Invitation.revoked_at.is_(None),
                    Invitation.expires_at > ctx.clock(),
                )
                .order_by(Invitation.created_at, Invitation.id)
                .limit(limit)
                .offset(offset)
            )
        ).all()
    return {"data": [_invitation(row) for row in rows]}


@router.delete(
    "/v1/organizations/{organization_id}/invitations/{invitation_id}", status_code=204
)
async def revoke_invitation(
    organization_id: UUID, invitation_id: UUID, user: Authed, ctx: Ctx, meta: Meta
) -> Response:
    async with ctx.db.transaction() as session:
        actor = await require_member(
            session, user, organization_id, Role.ADMIN, lock=True
        )
        invitation = await session.scalar(
            select(Invitation).where(
                Invitation.id == invitation_id,
                Invitation.organization_id == organization_id,
                Invitation.accepted_at.is_(None),
            )
        )
        if invitation is None:
            raise NotFound("Invitation not found")
        if invitation.role == Role.OWNER and actor.role is not Role.OWNER:
            raise Forbidden("Only an owner can revoke an owner invitation")
        if invitation.revoked_at is None:
            invitation.revoked_at = ctx.clock()
            audit.record(
                session,
                now=ctx.clock(),
                action="invitation.revoked",
                target_type="invitation",
                target_id=invitation_id,
                organization_id=organization_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
            )
    return Response(status_code=204)


@router.post("/v1/invitations/accept")
async def accept_invitation(
    body: AcceptInvitationRequest, user: SessionUser, ctx: Ctx, meta: Meta
) -> dict:
    """The signed-in user must own the invited address, and the inviter must still
    be allowed to grant the role. An existing membership is never changed."""
    invalid = BadRequest("Invalid or expired invitation", code="INVALID_TOKEN")
    token = body.token.get_secret_value()
    invitation_id = parse_user_token(TokenKind.INVITATION, token)
    if invitation_id is None:
        raise invalid
    async with ctx.db.transaction() as session:
        organization_id = await session.scalar(
            select(Invitation.organization_id).where(Invitation.id == invitation_id)
        )
        if organization_id is None:
            raise invalid
        organization = await session.scalar(
            select(Organization).where(Organization.id == organization_id).with_for_update()
        )
        invitation = await session.scalar(
            select(Invitation).where(Invitation.id == invitation_id)
        )
        now = ctx.clock()
        if (
            organization is None
            or invitation is None
            or not ctx.secrets.matches("invitation", token, invitation.token_hash)
            or invitation.accepted_at is not None
            or invitation.revoked_at is not None
            or invitation.expires_at <= now
            or invitation.email != user.email
        ):
            raise invalid
        role = Role(invitation.role)
        inviter_role = await session.scalar(
            select(Member.role).where(
                Member.organization_id == organization_id,
                Member.user_id == invitation.invited_by,
            )
        )
        required = Role.OWNER if role is Role.OWNER else Role.ADMIN
        if inviter_role is None or not has_role(Role(inviter_role), required):
            raise invalid
        existing = await session.scalar(
            select(Member.role).where(
                Member.organization_id == organization_id, Member.user_id == user.user_id
            )
        )
        if existing is not None:
            raise Conflict("You are already a member of this organization")
        invitation.accepted_at = now
        session.add(
            Member(
                organization_id=organization_id,
                user_id=user.user_id,
                role=role.value,
                created_at=now,
            )
        )
        audit.record(
            session,
            now=now,
            action="invitation.accepted",
            target_type="invitation",
            target_id=invitation_id,
            organization_id=organization_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"role": role.value},
        )
    return _organization(organization, role)
