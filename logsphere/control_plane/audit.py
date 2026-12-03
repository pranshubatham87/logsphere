"""Audit events. ``record`` adds to the caller's transaction, so the action and
its audit row are committed together or not at all."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.contracts.models import Role
from logsphere.control_plane.access import require_member
from logsphere.control_plane.context import ControlPlane, get_context
from logsphere.control_plane.sessions import CurrentUser, current_actor, current_user_ungated
from logsphere.control_plane.tables import AuditEvent

router = APIRouter()


def record(
    session: AsyncSession,
    *,
    now: datetime,
    action: str,
    target_type: str,
    target_id: object,
    organization_id: UUID | None = None,
    project_id: UUID | None = None,
    actor_id: UUID | None = None,
    request_id: str = "",
    details: dict[str, Any] | None = None,
) -> None:
    """details must never contain passwords, tokens or customer log data."""
    session.add(
        AuditEvent(
            organization_id=organization_id,
            project_id=project_id,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=str(target_id),
            details=details or {},
            request_id=request_id,
            created_at=now,
        )
    )


@router.get("/v1/organizations/{organization_id}/audit-events")
async def list_audit_events(
    organization_id: UUID,
    user: Annotated[CurrentUser, Depends(current_actor)],
    ctx: Annotated[ControlPlane, Depends(get_context)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    before: Annotated[int | None, Query(ge=1, le=2**62)] = None,
) -> dict:
    async with ctx.db.read() as session:
        await require_member(session, user, organization_id, Role.ADMIN)
        statement = select(AuditEvent).where(AuditEvent.organization_id == organization_id)
        if before is not None:
            statement = statement.where(AuditEvent.id < before)
        rows = (await session.scalars(statement.order_by(AuditEvent.id.desc()).limit(limit))).all()
    return {
        "data": [
            {
                "id": row.id,
                "action": row.action,
                "actor_id": row.actor_id,
                "project_id": row.project_id,
                "target_type": row.target_type,
                "target_id": row.target_id,
                "details": row.details,
                "request_id": row.request_id,
                "created_at": row.created_at,
            }
            for row in rows
        ],
        "next_before": rows[-1].id if len(rows) == limit else None,
    }


@router.get("/v1/users/me/security-events")
async def my_security_events(
    user: Annotated[CurrentUser, Depends(current_user_ungated)],
    ctx: Annotated[ControlPlane, Depends(get_context)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    before: Annotated[int | None, Query(ge=1, le=2**62)] = None,
) -> dict:
    """The account's own sign-in and MFA events, including failed logins. Session only."""
    async with ctx.db.read() as session:
        statement = select(AuditEvent).where(
            AuditEvent.actor_id == user.user_id,
            AuditEvent.organization_id.is_(None),
            AuditEvent.action.like("user.%") | AuditEvent.action.like("mfa.%"),
        )
        if before is not None:
            statement = statement.where(AuditEvent.id < before)
        rows = (await session.scalars(statement.order_by(AuditEvent.id.desc()).limit(limit))).all()
    return {
        "data": [
            {
                "id": row.id,
                "action": row.action,
                "details": row.details,
                "request_id": row.request_id,
                "created_at": row.created_at,
            }
            for row in rows
        ],
        "next_before": rows[-1].id if len(rows) == limit else None,
    }
