"""Writing to the notification outbox. Always called inside the transaction that changes state."""

from __future__ import annotations

from datetime import datetime, timedelta
from uuid import UUID

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.alerting.engine import Notify, idempotency_key, render_notification
from logsphere.alerting.tables import AlertDestination, AlertRule, NotificationOutbox

logger = structlog.get_logger("logsphere.alerting.outbox")

# Recipients of email destinations are not verified, so alert mail is capped hard: an admin can
# not turn a project into a mail cannon aimed at third parties. Counted over the last hour from
# the outbox itself, so the cap holds across instances.
EMAIL_HOURLY_CAP_PER_PROJECT = 100
EMAIL_HOURLY_CAP_PER_TENANT = 300


async def _email_budget(session: AsyncSession, rule: AlertRule, now: datetime) -> int:
    since = now - timedelta(hours=1)
    base = (
        select(func.count())
        .select_from(NotificationOutbox)
        .where(NotificationOutbox.destination_type == "email", NotificationOutbox.created_at >= since)
    )
    project = await session.scalar(base.where(NotificationOutbox.project_id == rule.project_id))
    tenant = await session.scalar(base.where(NotificationOutbox.tenant_id == rule.tenant_id))
    return max(
        0,
        min(
            EMAIL_HOURLY_CAP_PER_PROJECT - (project or 0),
            EMAIL_HOURLY_CAP_PER_TENANT - (tenant or 0),
        ),
    )


async def enqueue_for_rule(
    session: AsyncSession,
    rule: AlertRule,
    *,
    transition: Notify,
    incident_id: str,
    value: float | None,
    now: datetime,
    reason: str | None = None,
) -> int:
    """One outbox row per destination of the rule that still exists. Returns rows added.

    The idempotency key is unique, so replaying the same transition adds nothing.
    """
    wanted = [UUID(d) for d in rule.destination_ids]
    if not wanted:
        return 0
    destinations = (
        await session.scalars(
            select(AlertDestination).where(
                AlertDestination.id.in_(wanted),
                AlertDestination.project_id == rule.project_id,
                AlertDestination.tenant_id == rule.tenant_id,
            )
        )
    ).all()
    subject, body, payload = render_notification(
        transition=transition,
        rule_name=rule.name,
        rule_kind=rule.kind,
        severity=rule.severity,
        window_seconds=rule.window_seconds,
        value=value,
        threshold_operator=rule.threshold_operator,
        threshold_value=rule.threshold_value,
        condition=rule.condition_json,
        incident_id=incident_id,
        alert_id=str(rule.id),
        project_id=str(rule.project_id),
        at=now,
        reason=reason,
    )
    keys = {
        d.id: idempotency_key(str(rule.id), incident_id, transition, str(d.id)) for d in destinations
    }
    existing = set(
        (
            await session.scalars(
                select(NotificationOutbox.idempotency_key).where(
                    NotificationOutbox.idempotency_key.in_(list(keys.values()))
                )
            )
        ).all()
    )
    added = 0
    email_budget = await _email_budget(session, rule, now)
    for destination in destinations:
        key = keys[destination.id]
        if key in existing:
            continue
        if destination.type == "email":
            if email_budget <= 0:
                logger.warning("email_notification_capped", alert_id=str(rule.id))
                continue
            email_budget -= 1
        session.add(
            NotificationOutbox(
                idempotency_key=key,
                tenant_id=rule.tenant_id,
                project_id=rule.project_id,
                alert_id=rule.id,
                destination_id=destination.id,
                destination_type=destination.type,
                transition=transition,
                subject=subject,
                body=body,
                payload_json=payload,
                status="pending",
                attempts=0,
                next_attempt_at=now,
                created_at=now,
            )
        )
        added += 1
    return added
