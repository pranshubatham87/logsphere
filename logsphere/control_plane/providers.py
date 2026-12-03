"""Implementations of the control-plane ports used by the data plane.

Nothing is cached: a revocation or deletion is visible to the next call. Database
failures raise Unavailable.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import func, select

from logsphere.common.config import Settings
from logsphere.contracts.errors import Forbidden, NotFound, Unauthorized
from logsphere.contracts.models import (
    AccessContext,
    FieldMapping,
    Principal,
    ProjectState,
    ProjectStatus,
    Role,
)
from logsphere.control_plane.access import require_project
from logsphere.control_plane.configuration import mapping_from_row
from logsphere.control_plane.context import Clock, ControlOptions, utcnow
from logsphere.control_plane.db import Database
from logsphere.control_plane.plans import get_plan
from logsphere.control_plane.security import SecretHasher, parse_ingest_key
from logsphere.control_plane.pat_usage import LastUsedTracker
from logsphere.control_plane.sessions import authenticate_actor, require_mfa_if_needed
from logsphere.control_plane.tables import (
    ApiKey,
    Environment,
    FieldMappingRow,
    Organization,
    Project,
)

_BAD_KEY = "Invalid or revoked ingestion key"


class SqlKeyVerifier:
    def __init__(self, db: Database, settings: Settings) -> None:
        self._db = db
        self._secrets = SecretHasher(settings.secret_key.get_secret_value())

    async def verify(self, token: str) -> Principal:
        prefix = parse_ingest_key(token)
        if prefix is None:
            raise Unauthorized(_BAD_KEY)
        async with self._db.read() as session:
            row = (
                await session.execute(
                    select(ApiKey, Project, Organization)
                    .join(Project, Project.id == ApiKey.project_id)
                    .join(Organization, Organization.id == Project.organization_id)
                    .where(ApiKey.prefix == prefix)
                )
            ).first()
            key = row[0] if row else None
            # Check the secret first: only a real key holder learns about the project.
            if not self._secrets.matches("api_key", token, key.key_hash if key else None):
                raise Unauthorized(_BAD_KEY)
            if key.revoked_at is not None:
                raise Unauthorized(_BAD_KEY)
            project, organization = row[1], row[2]
            if project.status != ProjectStatus.ACTIVE or organization.status != "active":
                raise Forbidden("The project is not active")
            environments = (
                await session.scalars(
                    select(Environment.name).where(Environment.project_id == project.id)
                )
            ).all()
            mapping_version = await session.scalar(
                select(func.max(FieldMappingRow.version)).where(
                    FieldMappingRow.project_id == project.id
                )
            )
        plan = get_plan(organization.plan_id)
        return Principal(
            key_id=key.id,
            tenant_id=organization.id,
            project_id=project.id,
            scopes=frozenset(key.scopes),
            quota=plan.quota,
            retention_days=plan.effective_retention(project.retention_days),
            mapping_version=mapping_version,
            environments=frozenset(environments),
        )


class SqlProjectAuthorizer:
    def __init__(
        self,
        db: Database,
        settings: Settings,
        *,
        clock: Clock = utcnow,
        options: ControlOptions | None = None,
    ) -> None:
        self._db = db
        self._secrets = SecretHasher(settings.secret_key.get_secret_value())
        self._clock = clock
        # Pass the control plane's options to apply require_mfa_for_admins here too.
        self._options = options or ControlOptions()
        self._pat_usage = LastUsedTracker(
            db,
            granularity=self._options.pat_last_used_granularity,
            max_pending=self._options.max_pending_pat_touches,
            clock=clock,
        )

    async def authorize(self, token: str, project_id: UUID) -> AccessContext:
        """Any role may read. A project being deleted is no longer queryable.

        Accepts a session access token or a personal access token (limited to its
        organization and role cap, in the same authorization table as the control
        plane routes). Ingestion keys are rejected.
        """
        async with self._db.read() as session:
            user = await authenticate_actor(session, self._secrets, token, self._clock())
            await require_mfa_if_needed(session, self._options, user.user_id)
            access = await require_project(session, user, project_id, Role.VIEWER)
        if user.scope is not None:
            self._pat_usage.touch(user.session_id)
        if access.project.status != ProjectStatus.ACTIVE or access.organization.status != "active":
            raise NotFound("Project not found")
        plan = get_plan(access.organization.plan_id)
        return AccessContext(
            user_id=user.user_id,
            tenant_id=access.organization.id,
            project_id=project_id,
            role=access.role,
            retention_days=plan.effective_retention(access.project.retention_days),
            max_query_range_hours=plan.max_query_range_hours,
            max_concurrent_queries=plan.max_concurrent_queries,
        )


class SqlMappingProvider:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def get_mapping(
        self, tenant_id: UUID, project_id: UUID, version: int
    ) -> FieldMapping | None:
        async with self._db.read() as session:
            row = await session.scalar(
                select(FieldMappingRow)
                .join(Project, Project.id == FieldMappingRow.project_id)
                .where(
                    Project.organization_id == tenant_id,
                    FieldMappingRow.project_id == project_id,
                    FieldMappingRow.version == version,
                )
            )
        return None if row is None else mapping_from_row(row)


class SqlProjectDirectory:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def get_project_state(self, tenant_id: UUID, project_id: UUID) -> ProjectState | None:
        async with self._db.read() as session:
            row = (
                await session.execute(
                    select(
                        Project.status,
                        Project.retention_days,
                        Organization.plan_id,
                        Organization.status.label("organization_status"),
                    )
                    .join(Organization, Organization.id == Project.organization_id)
                    .where(Project.id == project_id, Project.organization_id == tenant_id)
                )
            ).first()
        if row is None:
            return None
        return ProjectState(
            tenant_id=tenant_id,
            project_id=project_id,
            # An inactive organization is not ingestible, whatever the project says.
            status=(
                ProjectStatus(row.status)
                if row.organization_status == "active"
                else ProjectStatus.PENDING_DELETION
            ),
            retention_days=get_plan(row.plan_id).effective_retention(row.retention_days),
        )
