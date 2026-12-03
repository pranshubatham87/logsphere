"""Projects and environments. Deleting only marks the project; see deletion.py."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Path, Query, Response
from pydantic import Field, field_validator
from sqlalchemy import delete, func, select

from logsphere.contracts.errors import Conflict, NotFound
from logsphere.contracts.models import ENVIRONMENT_PATTERN, ProjectStatus, Role
from logsphere.control_plane import audit
from logsphere.control_plane.access import require_member, require_project
from logsphere.control_plane.context import ControlPlane, RequestMeta, get_context, get_meta
from logsphere.control_plane.plans import DEFAULT_RETENTION_DAYS, Plan, get_plan
from logsphere.control_plane.schemas import Name, PageLimit, PageOffset, RequestModel
from logsphere.control_plane.sessions import CurrentUser, current_actor
from logsphere.control_plane.tables import Environment, Member, Organization, Project

router = APIRouter()

Authed = Annotated[CurrentUser, Depends(current_actor)]
Ctx = Annotated[ControlPlane, Depends(get_context)]
Meta = Annotated[RequestMeta, Depends(get_meta)]


class ProjectRequest(RequestModel):
    organization_id: UUID
    name: Name
    retention_days: int | None = Field(default=None, ge=1, le=36_500)


class ProjectUpdateRequest(RequestModel):
    name: Name


class EnvironmentRequest(RequestModel):
    name: str = Field(pattern=ENVIRONMENT_PATTERN)

    @field_validator("name")
    @classmethod
    def _addressable(cls, value: str) -> str:
        # Dot segments are removed from URLs, so such a name could never be deleted.
        if value in (".", ".."):
            raise ValueError("this name is reserved")
        return value


def project_view(project: Project, plan: Plan) -> dict:
    return {
        "id": project.id,
        "organization_id": project.organization_id,
        "name": project.name,
        "status": project.status,
        "retention_days": plan.effective_retention(project.retention_days),
        "created_at": project.created_at,
        "deletion_requested_at": project.deletion_requested_at,
    }


def check_retention(days: int, plan: Plan) -> None:
    if days > plan.max_retention_days:
        raise Conflict(
            f"Your plan allows at most {plan.max_retention_days} days of retention",
            code="PLAN_LIMIT",
        )


@router.post("/v1/projects", status_code=201)
async def create_project(body: ProjectRequest, user: Authed, ctx: Ctx, meta: Meta) -> dict:
    async with ctx.db.transaction() as session:
        access = await require_member(
            session, user, body.organization_id, Role.ADMIN, lock=True
        )
        plan = get_plan(access.organization.plan_id)
        retention = body.retention_days or plan.effective_retention(DEFAULT_RETENTION_DAYS)
        check_retention(retention, plan)
        count = await session.scalar(
            select(func.count())
            .select_from(Project)
            .where(
                Project.organization_id == body.organization_id,
                Project.status != ProjectStatus.DELETED.value,
            )
        )
        if count >= plan.max_projects:
            raise Conflict("Your plan's project limit is reached", code="PLAN_LIMIT")
        now = ctx.clock()
        project = Project(
            id=uuid4(),
            organization_id=body.organization_id,
            name=body.name,
            status=ProjectStatus.ACTIVE.value,
            retention_days=retention,
            created_at=now,
            attempts=0,
        )
        session.add(project)
        audit.record(
            session,
            now=now,
            action="project.created",
            target_type="project",
            target_id=project.id,
            organization_id=body.organization_id,
            project_id=project.id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"retention_days": retention},
        )
    return project_view(project, plan)


@router.get("/v1/projects")
async def list_projects(
    user: Authed,
    ctx: Ctx,
    organization_id: UUID | None = None,
    limit: Annotated[PageLimit, Query()] = 100,
    offset: Annotated[PageOffset, Query()] = 0,
) -> dict:
    async with ctx.db.read() as session:
        statement = (
            select(Project, Organization.plan_id)
            .join(Organization, Organization.id == Project.organization_id)
            .join(Member, Member.organization_id == Project.organization_id)
            .where(Member.user_id == user.user_id, Project.status != ProjectStatus.DELETED.value)
        )
        if user.scope is not None:
            statement = statement.where(Project.organization_id == user.scope.organization_id)
        if organization_id is not None:
            await require_member(session, user, organization_id, Role.VIEWER)
            statement = statement.where(Project.organization_id == organization_id)
        rows = (
            await session.execute(
                statement.order_by(Project.created_at, Project.id).limit(limit).offset(offset)
            )
        ).all()
    return {"data": [project_view(p, get_plan(plan_id)) for p, plan_id in rows]}


@router.get("/v1/projects/{project_id}")
async def get_project(project_id: UUID, user: Authed, ctx: Ctx) -> dict:
    async with ctx.db.read() as session:
        access = await require_project(session, user, project_id, Role.VIEWER)
    return project_view(access.project, get_plan(access.organization.plan_id))


@router.patch("/v1/projects/{project_id}")
async def update_project(
    project_id: UUID, body: ProjectUpdateRequest, user: Authed, ctx: Ctx, meta: Meta
) -> dict:
    async with ctx.db.transaction() as session:
        access = await require_project(
            session, user, project_id, Role.ADMIN, lock=True, active=True
        )
        old = access.project.name
        access.project.name = body.name
        audit.record(
            session,
            now=ctx.clock(),
            action="project.updated",
            target_type="project",
            target_id=project_id,
            organization_id=access.organization.id,
            project_id=project_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
            details={"old_name": old, "new_name": body.name},
        )
    return project_view(access.project, get_plan(access.organization.plan_id))


@router.delete("/v1/projects/{project_id}", status_code=202)
async def delete_project(project_id: UUID, user: Authed, ctx: Ctx, meta: Meta) -> dict:
    """Block ingestion now; log data is removed later by the DeletionWorker.

    Repeating the request changes nothing.
    """
    async with ctx.db.transaction() as session:
        access = await require_project(session, user, project_id, Role.ADMIN, lock=True)
        project = access.project
        if project.status == ProjectStatus.ACTIVE:
            now = ctx.clock()
            project.status = ProjectStatus.PENDING_DELETION.value
            project.deletion_requested_at = now
            audit.record(
                session,
                now=now,
                action="project.deletion_requested",
                target_type="project",
                target_id=project_id,
                organization_id=access.organization.id,
                project_id=project_id,
                actor_id=user.user_id,
                request_id=meta.request_id,
            )
    return project_view(project, get_plan(access.organization.plan_id))


@router.post("/v1/projects/{project_id}/environments", status_code=201)
async def create_environment(
    project_id: UUID, body: EnvironmentRequest, user: Authed, ctx: Ctx, meta: Meta
) -> dict:
    """Once a project has environments, ingestion accepts only those names."""
    async with ctx.db.transaction() as session:
        access = await require_project(
            session, user, project_id, Role.ADMIN, lock=True, active=True
        )
        names = (
            await session.scalars(
                select(Environment.name).where(Environment.project_id == project_id)
            )
        ).all()
        if body.name in names:
            raise Conflict("This environment already exists")
        if len(names) >= ctx.options.max_environments_per_project:
            raise Conflict("Environment limit reached", code="LIMIT_REACHED")
        now = ctx.clock()
        session.add(Environment(project_id=project_id, name=body.name, created_at=now))
        audit.record(
            session,
            now=now,
            action="environment.created",
            target_type="environment",
            target_id=body.name,
            organization_id=access.organization.id,
            project_id=project_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
        )
    return {"name": body.name, "created_at": now}


@router.get("/v1/projects/{project_id}/environments")
async def list_environments(project_id: UUID, user: Authed, ctx: Ctx) -> dict:
    async with ctx.db.read() as session:
        await require_project(session, user, project_id, Role.VIEWER)
        rows = (
            await session.scalars(
                select(Environment)
                .where(Environment.project_id == project_id)
                .order_by(Environment.name)
                .limit(200)
            )
        ).all()
    return {"data": [{"name": r.name, "created_at": r.created_at} for r in rows]}


@router.delete("/v1/projects/{project_id}/environments/{name}", status_code=204)
async def delete_environment(
    project_id: UUID,
    name: Annotated[str, Path(pattern=ENVIRONMENT_PATTERN)],
    user: Authed,
    ctx: Ctx,
    meta: Meta,
) -> Response:
    """Removing the last environment makes the project accept any environment name."""
    async with ctx.db.transaction() as session:
        access = await require_project(
            session, user, project_id, Role.ADMIN, lock=True, active=True
        )
        removed = await session.execute(
            delete(Environment).where(
                Environment.project_id == project_id, Environment.name == name
            )
        )
        if removed.rowcount != 1:
            raise NotFound("Environment not found")
        audit.record(
            session,
            now=ctx.clock(),
            action="environment.deleted",
            target_type="environment",
            target_id=name,
            organization_id=access.organization.id,
            project_id=project_id,
            actor_id=user.user_id,
            request_id=meta.request_id,
        )
    return Response(status_code=204)
