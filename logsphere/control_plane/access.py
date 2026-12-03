"""Role-based authorization, enforced in the same transaction as the action.

Outsiders get NotFound, so ids cannot be probed. Members whose role is too low
get Forbidden.

A personal access token acts as its creator but only inside one organization and never
above its role cap: another organization is NotFound, and the effective role is the lower
of the member's current role and the cap.

Writers pass ``lock=True``: the organization row is locked first (the single lock
order for everything inside an organization) and the role is read afterwards, so a
concurrent demotion cannot be overtaken.
"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.contracts.errors import Conflict, Forbidden, NotFound
from logsphere.contracts.models import ProjectStatus, Role
from logsphere.control_plane.tables import Member, Organization, Project

ROLE_RANK = {Role.VIEWER: 0, Role.MEMBER: 1, Role.ADMIN: 2, Role.OWNER: 3}


@dataclass(frozen=True)
class TokenScope:
    """Limits of a personal access token."""

    organization_id: UUID
    role_cap: Role


def cap_role(role: Role, scope: TokenScope | None) -> Role:
    if scope is not None and ROLE_RANK[scope.role_cap] < ROLE_RANK[role]:
        return scope.role_cap
    return role


def _actor(actor: object) -> tuple[UUID, TokenScope | None]:
    """A bare user id (a full session) or anything with user_id and scope (CurrentUser)."""
    if isinstance(actor, UUID):
        return actor, None
    return actor.user_id, actor.scope  # type: ignore[attr-defined]


@dataclass(frozen=True)
class OrgAccess:
    organization: Organization
    role: Role


@dataclass(frozen=True)
class ProjectAccess:
    project: Project
    organization: Organization
    role: Role


def has_role(role: Role, minimum: Role) -> bool:
    return ROLE_RANK[role] >= ROLE_RANK[minimum]


def check_role(role: Role, minimum: Role) -> None:
    if not has_role(role, minimum):
        raise Forbidden("Your role does not allow this action")


async def _membership(
    session: AsyncSession, user_id: UUID, organization_id: UUID, lock: bool
) -> tuple[Organization, Role] | None:
    statement = select(Organization).where(Organization.id == organization_id)
    if lock:
        statement = statement.with_for_update()
    organization = await session.scalar(statement)
    if organization is None:
        return None
    role = await session.scalar(
        select(Member.role).where(
            Member.organization_id == organization_id, Member.user_id == user_id
        )
    )
    return None if role is None else (organization, Role(role))


async def require_member(
    session: AsyncSession,
    actor: object,
    organization_id: UUID,
    minimum: Role,
    *,
    lock: bool = False,
    not_found: str = "Organization not found",
) -> OrgAccess:
    user_id, scope = _actor(actor)
    if scope is not None and scope.organization_id != organization_id:
        raise NotFound(not_found)
    # Check membership before locking, so outsiders cannot contend for another tenant's lock.
    is_member = await session.scalar(
        select(Member.user_id).where(
            Member.organization_id == organization_id, Member.user_id == user_id
        )
    )
    found = None
    if is_member is not None:
        found = await _membership(session, user_id, organization_id, lock)
    if found is None:
        raise NotFound(not_found)
    role = cap_role(found[1], scope)
    check_role(role, minimum)
    return OrgAccess(found[0], role)


async def require_project(
    session: AsyncSession,
    actor: object,
    project_id: UUID,
    minimum: Role,
    *,
    lock: bool = False,
    active: bool = False,
    not_found: str = "Project not found",
) -> ProjectAccess:
    """A deleted project is NotFound. With active=True a pending deletion is a Conflict."""
    organization_id = await session.scalar(
        select(Project.organization_id).where(Project.id == project_id)
    )
    if organization_id is None:
        raise NotFound(not_found)
    access = await require_member(
        session, actor, organization_id, Role.VIEWER, lock=lock, not_found=not_found
    )
    # Read after the lock so the status is current.
    project = await session.scalar(select(Project).where(Project.id == project_id))
    if project is None or project.status == ProjectStatus.DELETED:
        raise NotFound(not_found)
    check_role(access.role, minimum)
    if active and project.status != ProjectStatus.ACTIVE:
        raise Conflict("The project is being deleted", code="PROJECT_NOT_ACTIVE")
    return ProjectAccess(project, access.organization, access.role)
