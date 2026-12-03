"""The alerting API (port 8003).

Authorization: every endpoint authorizes the bearer token for exactly one project through the
ProjectAuthorizer. Endpoints addressed by rule or destination id look the object up first and
then authorize against ITS project; an unknown id and an id of a project the caller cannot see
both end in the same 404 (an unknown id is authorized against a random project, so a bad token
still gets 401 and nothing is learned from timing or status). Roles: viewer reads; member
reads (and, when added, acknowledges); admin and owner create, change, delete and test.
tenant_id and project_id of every stored row come only from the AccessContext.

Secrets: webhook signing secrets are accepted on create, stored encrypted and never returned.
Destination urls are returned without their query string (it may carry a token).
"""

from __future__ import annotations

import asyncio
import contextlib
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

import structlog
from fastapi import Depends, FastAPI, Query, Request, Response
from pydantic import ValidationError
from sqlalchemy import delete, func, select, update

from logsphere.alerting import schemas
from logsphere.alerting.outbox import enqueue_for_rule
from logsphere.alerting.secrets import SecretBox, SecretUnreadable
from logsphere.alerting.tables import (
    AlertDestination,
    AlertHistory,
    AlertRule,
    AlertState,
)
from logsphere.common.config import Env, Settings
from logsphere.common.http import bearer_token, install_common
from logsphere.contracts.errors import (
    Conflict,
    Forbidden,
    LogSphereError,
    NotFound,
    RateLimited,
    Unauthorized,
    Unavailable,
    Unprocessable,
)
from logsphere.contracts.models import AccessContext, ProjectStatus, Role
from logsphere.contracts.ports import LogStore, Notification, NotificationSender, ProjectAuthorizer, ProjectDirectory
from logsphere.contracts.query import Filter
from logsphere.control_plane.db import Database
from logsphere.control_plane.tables import Project
from logsphere.notifications.errors import PermanentDeliveryError
from logsphere.notifications.ssrf import BlockedDestination, parse_url

logger = structlog.get_logger("logsphere.alerting")

WRITERS = frozenset({Role.OWNER, Role.ADMIN})
TEST_INTERVAL_SECONDS = 5.0
# Test mail goes to unverified recipients: at most this many recipient addresses per project and
# hour (per API instance; the alert mail itself is capped in the shared outbox).
TEST_RECIPIENTS_PER_PROJECT_HOUR = 20
_MAX_TEST_MEMORY = 10_000


def _utcnow() -> datetime:
    return datetime.now(UTC)


async def _token(request: Request) -> str:
    token = bearer_token(request)
    if token.startswith("ls_ingest_"):
        raise Unauthorized("Ingestion keys cannot be used here")
    return token


Token = Annotated[str, Depends(_token)]


def _public_url(url: str) -> str:
    """Scheme and host only. Slack, Teams and Discord webhooks carry their credential in the
    path, so the path is masked (and the query dropped) for every reader."""
    parts = urlsplit(url)
    path = "/" if parts.path in ("", "/") else "/***"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _invalid(exc: ValidationError) -> Unprocessable:
    details = [
        {"location": ".".join(str(p) for p in e["loc"]), "message": e["msg"]}
        for e in exc.errors()[:10]
    ]
    return Unprocessable("Invalid configuration", code="INVALID_REQUEST", details=details)


def rule_body(rule: AlertRule, state: AlertState | None) -> dict[str, Any]:
    is_no_logs = rule.kind == "no_logs"
    return {
        "id": str(rule.id),
        "project_id": str(rule.project_id),
        "name": rule.name,
        "kind": rule.kind,
        "enabled": rule.enabled,
        "window_seconds": rule.window_seconds,
        "condition": None if is_no_logs else rule.condition_json,
        "threshold": None
        if is_no_logs
        else {"operator": rule.threshold_operator, "value": rule.threshold_value},
        "service": rule.condition_json.get("value") if is_no_logs else None,
        "severity": rule.severity,
        "cooldown_seconds": rule.cooldown_seconds,
        "for_seconds": rule.for_seconds,
        "destination_ids": list(rule.destination_ids),
        "state": None
        if state is None
        else {
            "state": state.state,
            "since": state.since.isoformat(),
            "last_value": state.last_value,
            "last_evaluated_at": state.last_evaluated_at.isoformat()
            if state.last_evaluated_at
            else None,
            "last_error": state.last_error,
        },
        "created_at": rule.created_at.isoformat(),
        "updated_at": rule.updated_at.isoformat(),
    }


def destination_body(destination: AlertDestination) -> dict[str, Any]:
    if destination.type == "webhook":
        config: dict[str, Any] = {
            "url": _public_url(destination.config_json["url"]),
            "has_secret": bool(destination.secret_enc),
        }
    else:
        config = {"to": list(destination.config_json["to"])}
    return {
        "id": str(destination.id),
        "project_id": str(destination.project_id),
        "type": destination.type,
        "name": destination.name,
        "config": config,
        "created_at": destination.created_at.isoformat(),
    }


def create_app(
    settings: Settings,
    *,
    authorizer: ProjectAuthorizer,
    store: LogStore,
    directory: ProjectDirectory,
    database: Database | None = None,
    sender: NotificationSender | None = None,
) -> FastAPI:
    owns_database = database is None
    db = database or Database(settings.database_url)
    box = SecretBox.from_settings(settings)
    allow_loopback = settings.env in (Env.DEVELOPMENT, Env.TEST)
    if sender is None:
        from logsphere.notifications.senders import create_sender

        sender = create_sender(settings)
    test_times: dict[UUID, float] = {}
    test_budget: dict[UUID, tuple[float, int]] = {}

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_database:
                await db.close()

    app = FastAPI(title="LogSphere Alerting API", lifespan=lifespan)
    install_common(app, service="alerting", max_body_bytes=min(settings.max_request_bytes, 65_536))
    app.state.database = db

    async def store_ready() -> None:
        await asyncio.wait_for(store.ping(), 2.0)

    async def database_ready() -> None:
        await asyncio.wait_for(db.ping(), 2.0)

    app.state.readiness_checks.extend([store_ready, database_ready])

    # ------------------------------------------------------------ authorization

    async def authorize(token: str, project_id: UUID, *, write: bool = False) -> AccessContext:
        try:
            access = await asyncio.wait_for(authorizer.authorize(token, project_id), 5.0)
        except (TimeoutError, Unavailable):
            raise Unavailable("Authorization is temporarily unavailable", retry_after=1) from None
        except LogSphereError:
            raise
        except Exception as exc:
            logger.error("alert_authorization_failed", error_type=type(exc).__name__)
            raise LogSphereError() from None
        if access.project_id != project_id:
            logger.error("alert_authorizer_project_mismatch")
            raise LogSphereError()
        try:
            state = await asyncio.wait_for(
                directory.get_project_state(access.tenant_id, access.project_id), 5.0
            )
        except (TimeoutError, Unavailable):
            raise Unavailable("Project lookup is temporarily unavailable", retry_after=1) from None
        if state is None or state.status is not ProjectStatus.ACTIVE:
            raise NotFound("Project not found")
        if write and access.role not in WRITERS:
            raise Forbidden("Your role does not allow changing alerts")
        return access

    async def authorize_rule(
        token: str, rule_id: UUID, *, write: bool
    ) -> tuple[AccessContext, AlertRule]:
        async with db.read() as session:
            rule = await session.get(AlertRule, rule_id)
        if rule is None or rule.deleted_at is not None:
            await authorize(token, uuid.uuid4())  # bad token: 401; otherwise the same 404
            raise NotFound("Alert not found")
        access = await authorize(token, rule.project_id, write=write)
        if access.tenant_id != rule.tenant_id:
            raise NotFound("Alert not found")
        return access, rule

    async def authorize_destination(
        token: str, destination_id: UUID, *, write: bool
    ) -> tuple[AccessContext, AlertDestination]:
        async with db.read() as session:
            destination = await session.get(AlertDestination, destination_id)
        if destination is None:
            await authorize(token, uuid.uuid4())
            raise NotFound("Destination not found")
        access = await authorize(token, destination.project_id, write=write)
        if access.tenant_id != destination.tenant_id:
            raise NotFound("Destination not found")
        return access, destination

    async def check_destinations(session: Any, access: AccessContext, ids: list[UUID]) -> None:
        if not ids:
            return
        found = set(
            (
                await session.scalars(
                    select(AlertDestination.id).where(
                        AlertDestination.id.in_(ids),
                        AlertDestination.project_id == access.project_id,
                        AlertDestination.tenant_id == access.tenant_id,
                    )
                )
            ).all()
        )
        if found != set(ids):
            # Same answer for "does not exist" and "belongs to another project".
            raise Unprocessable("Unknown destination", code="UNKNOWN_DESTINATION")

    async def retention_limit(access: AccessContext) -> int:
        state = await directory.get_project_state(access.tenant_id, access.project_id)
        return (state.retention_days if state else access.retention_days) * 86_400

    def check_window(window: int, retention_seconds: int) -> None:
        if window > settings.alert_max_window_seconds:
            raise Unprocessable(
                f"window_seconds may not exceed {settings.alert_max_window_seconds}",
                code="INVALID_WINDOW",
            )
        if window > retention_seconds:
            raise Unprocessable(
                "window_seconds exceeds the project's log retention", code="INVALID_WINDOW"
            )

    # -------------------------------------------------------------------- rules

    @app.post("/v1/projects/{project_id}/alerts", status_code=201)
    async def create_rule(project_id: UUID, body: schemas.RuleCreate, token: Token) -> dict:
        access = await authorize(token, project_id, write=True)
        check_window(body.window_seconds, await retention_limit(access))
        if body.kind == "no_logs":
            condition = Filter(field="service", operator="equals", value=body.service)
            threshold = schemas.Threshold(operator="less_than", value=1)
        else:
            assert body.condition is not None and body.threshold is not None
            condition, threshold = body.condition, body.threshold
        now = _utcnow()
        async with db.transaction() as session:
            # Serializes concurrent creates of one project (FOR UPDATE; SQLite is serialized anyway).
            locked = await session.scalar(
                select(Project.id)
                .where(Project.id == access.project_id, Project.organization_id == access.tenant_id)
                .with_for_update()
            )
            if locked is None:
                raise NotFound("Project not found")
            count = await session.scalar(
                select(func.count())
                .select_from(AlertRule)
                .where(AlertRule.project_id == access.project_id, AlertRule.deleted_at.is_(None))
            )
            if (count or 0) >= settings.alert_max_rules_per_project:
                raise Conflict(
                    f"At most {settings.alert_max_rules_per_project} alert rules per project",
                    code="ALERT_QUOTA_EXCEEDED",
                )
            await check_destinations(session, access, body.destination_ids)
            rule = AlertRule(
                id=uuid.uuid4(),
                tenant_id=access.tenant_id,
                project_id=access.project_id,
                name=body.name,
                kind=body.kind,
                enabled=body.enabled,
                window_seconds=body.window_seconds,
                condition_json=condition.model_dump(mode="json"),
                threshold_operator=threshold.operator,
                threshold_value=threshold.value,
                severity=body.severity,
                cooldown_seconds=body.cooldown_seconds,
                for_seconds=body.for_seconds,
                destination_ids=[str(d) for d in body.destination_ids],
                version=1,
                armed_at=now,
                created_by=access.user_id,
                created_at=now,
                updated_at=now,
            )
            session.add(rule)
            await session.flush()
            state = AlertState(rule_id=rule.id, state="NORMAL", since=now, next_eval_at=now)
            session.add(state)
            session.add(
                AlertHistory(
                    rule_id=rule.id,
                    tenant_id=rule.tenant_id,
                    project_id=rule.project_id,
                    at=now,
                    kind="created",
                    actor_user_id=access.user_id,
                    detail={"name": rule.name, "kind": rule.kind},
                )
            )
            return rule_body(rule, state)

    @app.get("/v1/projects/{project_id}/alerts")
    async def list_rules(project_id: UUID, token: Token) -> dict:
        access = await authorize(token, project_id)
        async with db.read() as session:
            rows = (
                await session.execute(
                    select(AlertRule, AlertState)
                    .join(AlertState, AlertState.rule_id == AlertRule.id, isouter=True)
                    .where(
                        AlertRule.project_id == access.project_id,
                        AlertRule.tenant_id == access.tenant_id,
                        AlertRule.deleted_at.is_(None),
                    )
                    .order_by(AlertRule.created_at, AlertRule.id)
                    .limit(settings.alert_max_rules_per_project + 1)
                )
            ).all()
        return {"data": [rule_body(rule, state) for rule, state in rows]}

    @app.patch("/v1/alerts/{rule_id}")
    async def update_rule(rule_id: UUID, body: schemas.RulePatch, token: Token) -> dict:
        access, found = await authorize_rule(token, rule_id, write=True)
        if found.kind == "no_logs" and (body.condition is not None or body.threshold is not None):
            raise Unprocessable("no_logs rules only take service", code="INVALID_REQUEST")
        if found.kind == "threshold" and body.service is not None:
            raise Unprocessable("service belongs to no_logs rules", code="INVALID_REQUEST")
        if body.window_seconds is not None:
            check_window(body.window_seconds, await retention_limit(access))
        now = _utcnow()
        async with db.transaction() as session:
            rule = (
                await session.execute(
                    select(AlertRule).where(AlertRule.id == rule_id).with_for_update()
                )
            ).scalar_one_or_none()
            if rule is None or rule.deleted_at is not None:
                raise NotFound("Alert not found")
            await check_destinations(session, access, body.destination_ids or [])
            state = await session.get(AlertState, rule_id, with_for_update=True)
            changed: list[str] = []
            material = False
            plain = {
                "name": body.name,
                "severity": body.severity,
                "cooldown_seconds": body.cooldown_seconds,
                "for_seconds": body.for_seconds,
            }
            for column, value in plain.items():
                if value is not None and value != getattr(rule, column):
                    changed.append(column)
            if body.destination_ids is not None:
                ids = [str(d) for d in body.destination_ids]
                if ids != list(rule.destination_ids):
                    changed.append("destination_ids")
            was_enabled = rule.enabled
            if body.enabled is not None and body.enabled != rule.enabled:
                changed.append("enabled")
                material = True
            if body.window_seconds is not None and body.window_seconds != rule.window_seconds:
                changed.append("window_seconds")
                material = True
            new_condition = None
            if found.kind == "no_logs" and body.service is not None:
                new_condition = Filter(field="service", operator="equals", value=body.service)
            elif body.condition is not None:
                new_condition = body.condition
            if new_condition is not None and new_condition.model_dump(mode="json") != rule.condition_json:
                changed.append("service" if rule.kind == "no_logs" else "condition")
                material = True
            if body.threshold is not None and (
                body.threshold.operator != rule.threshold_operator
                or body.threshold.value != rule.threshold_value
            ):
                changed.append("threshold")
                material = True
            if not changed:
                return rule_body(rule, state)
            reset = False
            if material and state is not None:
                # A firing, notified incident ends with a resolve notification: the receiver
                # must not be left with an alert that nobody evaluates any more.
                if state.state == "FIRING" and state.incident_notified and state.incident_id:
                    await enqueue_for_rule(
                        session,
                        rule,
                        transition="RESOLVED",
                        incident_id=state.incident_id,
                        value=state.last_value,
                        now=now,
                        reason="the alert rule was changed or disabled",
                    )
                reset = state.state != "NORMAL"
                state.state = "NORMAL"
                state.since = now
                state.pending_since = None
                state.incident_notified = False
                state.last_error = None
                state.error_count = 0
                state.next_eval_at = now
                # Clearing the lease fences off any evaluation that is running right now.
                state.lease_token = None
                state.lease_owner = None
                state.lease_expires_at = None
            if body.name is not None:
                rule.name = body.name
            if body.severity is not None:
                rule.severity = body.severity
            if body.cooldown_seconds is not None:
                rule.cooldown_seconds = body.cooldown_seconds
            if body.for_seconds is not None:
                rule.for_seconds = body.for_seconds
            if body.destination_ids is not None:
                rule.destination_ids = [str(d) for d in body.destination_ids]
            if body.window_seconds is not None:
                rule.window_seconds = body.window_seconds
            if new_condition is not None:
                rule.condition_json = new_condition.model_dump(mode="json")
            if body.threshold is not None:
                rule.threshold_operator = body.threshold.operator
                rule.threshold_value = body.threshold.value
            if body.enabled is not None:
                rule.enabled = body.enabled
            if material:
                rule.version += 1
                if rule.enabled and (not was_enabled or "window_seconds" in changed or "service" in changed):
                    rule.armed_at = now
            rule.updated_at = now
            session.add(
                AlertHistory(
                    rule_id=rule.id,
                    tenant_id=rule.tenant_id,
                    project_id=rule.project_id,
                    at=now,
                    kind="updated",
                    actor_user_id=access.user_id,
                    detail={"fields": changed, "state_reset": reset},
                )
            )
            await session.flush()
            return rule_body(rule, state)

    @app.delete("/v1/alerts/{rule_id}", status_code=204)
    async def delete_rule(rule_id: UUID, token: Token) -> Response:
        access, _found = await authorize_rule(token, rule_id, write=True)
        now = _utcnow()
        async with db.transaction() as session:
            rule = (
                await session.execute(
                    select(AlertRule).where(AlertRule.id == rule_id).with_for_update()
                )
            ).scalar_one_or_none()
            if rule is None or rule.deleted_at is not None:
                raise NotFound("Alert not found")
            state = await session.get(AlertState, rule_id, with_for_update=True)
            if state is not None:
                if state.state == "FIRING" and state.incident_notified and state.incident_id:
                    await enqueue_for_rule(
                        session,
                        rule,
                        transition="RESOLVED",
                        incident_id=state.incident_id,
                        value=state.last_value,
                        now=now,
                        reason="the alert rule was deleted",
                    )
                state.state = "NORMAL"
                state.since = now
                state.lease_token = None
                state.lease_owner = None
                state.lease_expires_at = None
            rule.deleted_at = now
            rule.version += 1
            rule.updated_at = now
            session.add(
                AlertHistory(
                    rule_id=rule.id,
                    tenant_id=rule.tenant_id,
                    project_id=rule.project_id,
                    at=now,
                    kind="deleted",
                    actor_user_id=access.user_id,
                    detail={"name": rule.name},
                )
            )
        return Response(status_code=204)

    @app.get("/v1/alerts/{rule_id}/history")
    async def rule_history(
        rule_id: UUID,
        token: Token,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        cursor: Annotated[int | None, Query(ge=1)] = None,
    ) -> dict:
        access, rule = await authorize_rule(token, rule_id, write=False)
        statement = (
            select(AlertHistory)
            .where(AlertHistory.rule_id == rule.id, AlertHistory.tenant_id == access.tenant_id)
            .order_by(AlertHistory.seq.desc())
            .limit(limit + 1)
        )
        if cursor is not None:
            statement = statement.where(AlertHistory.seq < cursor)
        async with db.read() as session:
            rows = (await session.scalars(statement)).all()
        page = rows[:limit]
        return {
            "data": [
                {
                    "id": row.seq,
                    "at": row.at.isoformat(),
                    "kind": row.kind,
                    "from_state": row.from_state,
                    "to_state": row.to_state,
                    "value": row.value,
                    "incident_id": row.incident_id,
                    "actor_user_id": str(row.actor_user_id) if row.actor_user_id else None,
                    "detail": row.detail,
                }
                for row in page
            ],
            "next_cursor": page[-1].seq if len(rows) > limit and page else None,
        }

    # ------------------------------------------------------------- destinations

    @app.post("/v1/projects/{project_id}/destinations", status_code=201)
    async def create_destination(
        project_id: UUID, body: schemas.DestinationCreate, token: Token
    ) -> dict:
        access = await authorize(token, project_id, write=True)
        secret_plain: str | None = None
        try:
            if body.type == "email":
                email = schemas.EmailConfig.model_validate(body.config)
                config: dict[str, Any] = {"to": sorted({str(a) for a in email.to})}
            else:
                hook = schemas.WebhookConfig.model_validate(body.config)
                try:
                    parse_url(hook.url, allow_loopback=allow_loopback)
                except BlockedDestination as exc:
                    raise Unprocessable(
                        f"Webhook url is not allowed: {exc}", code="INVALID_DESTINATION"
                    ) from None
                config = {"url": hook.url}
                secret_plain = hook.secret
        except ValidationError as exc:
            raise _invalid(exc) from None
        now = _utcnow()
        destination_id = uuid.uuid4()
        async with db.transaction() as session:
            locked = await session.scalar(
                select(Project.id)
                .where(Project.id == access.project_id, Project.organization_id == access.tenant_id)
                .with_for_update()
            )
            if locked is None:
                raise NotFound("Project not found")
            count = await session.scalar(
                select(func.count())
                .select_from(AlertDestination)
                .where(AlertDestination.project_id == access.project_id)
            )
            if (count or 0) >= schemas.MAX_DESTINATIONS_PER_PROJECT:
                raise Conflict(
                    f"At most {schemas.MAX_DESTINATIONS_PER_PROJECT} destinations per project",
                    code="DESTINATION_QUOTA_EXCEEDED",
                )
            destination = AlertDestination(
                id=destination_id,
                tenant_id=access.tenant_id,
                project_id=access.project_id,
                type=body.type,
                name=body.name,
                config_json=config,
                secret_enc=box.encrypt(destination_id, secret_plain) if secret_plain else None,
                created_by=access.user_id,
                created_at=now,
            )
            session.add(destination)
            await session.flush()
            return destination_body(destination)

    @app.get("/v1/projects/{project_id}/destinations")
    async def list_destinations(project_id: UUID, token: Token) -> dict:
        access = await authorize(token, project_id)
        async with db.read() as session:
            rows = (
                await session.scalars(
                    select(AlertDestination)
                    .where(
                        AlertDestination.project_id == access.project_id,
                        AlertDestination.tenant_id == access.tenant_id,
                    )
                    .order_by(AlertDestination.created_at, AlertDestination.id)
                    .limit(schemas.MAX_DESTINATIONS_PER_PROJECT + 1)
                )
            ).all()
        return {"data": [destination_body(d) for d in rows]}

    @app.delete("/v1/destinations/{destination_id}", status_code=204)
    async def delete_destination(destination_id: UUID, token: Token) -> Response:
        access, found = await authorize_destination(token, destination_id, write=True)
        now = _utcnow()
        async with db.transaction() as session:
            removed = await session.execute(
                delete(AlertDestination).where(
                    AlertDestination.id == destination_id,
                    AlertDestination.project_id == access.project_id,
                )
            )
            if removed.rowcount != 1:
                raise NotFound("Destination not found")
            # Rules stop referencing it; notifications already queued fail as destination_deleted.
            rules = (
                await session.scalars(
                    select(AlertRule)
                    .where(AlertRule.project_id == access.project_id, AlertRule.deleted_at.is_(None))
                    .with_for_update()
                )
            ).all()
            for rule in rules:
                if str(destination_id) in rule.destination_ids:
                    rule.destination_ids = [d for d in rule.destination_ids if d != str(destination_id)]
                    session.add(
                        AlertHistory(
                            rule_id=rule.id,
                            tenant_id=rule.tenant_id,
                            project_id=rule.project_id,
                            at=now,
                            kind="updated",
                            actor_user_id=access.user_id,
                            detail={"fields": ["destination_ids"], "removed": str(destination_id)},
                        )
                    )
        return Response(status_code=204)

    @app.post("/v1/destinations/{destination_id}/test")
    async def test_destination(destination_id: UUID, token: Token) -> dict:
        access, destination = await authorize_destination(token, destination_id, write=True)
        mono = time.monotonic()
        last = test_times.get(destination.id)
        if last is not None and mono - last < TEST_INTERVAL_SECONDS:
            raise RateLimited(
                "Test notifications are limited", retry_after=TEST_INTERVAL_SECONDS - (mono - last)
            )
        if len(test_times) >= _MAX_TEST_MEMORY:
            test_times.clear()
        if destination.type == "email":
            started, used = test_budget.get(access.project_id, (mono, 0))
            if mono - started >= 3600:
                started, used = mono, 0
            wanted = len(destination.config_json.get("to", []))
            if used + wanted > TEST_RECIPIENTS_PER_PROJECT_HOUR:
                raise RateLimited(
                    "Too many test emails for this project this hour",
                    retry_after=max(1.0, 3600 - (mono - started)),
                )
            if len(test_budget) >= _MAX_TEST_MEMORY:
                test_budget.clear()
            test_budget[access.project_id] = (started, used + wanted)
        test_times[destination.id] = mono
        config: dict[str, Any] = dict(destination.config_json)
        if destination.secret_enc:
            try:
                config["secret"] = box.decrypt(destination.id, destination.secret_enc)
            except SecretUnreadable:
                raise Unprocessable(
                    "The stored secret cannot be read; recreate the destination",
                    code="DESTINATION_REJECTED",
                ) from None
        now = _utcnow()
        notification = Notification(
            destination_type=destination.type,
            destination_id=destination.id,
            alert_id=uuid.UUID(int=0),
            idempotency_key=f"test:{destination.id}:{uuid.uuid4()}",
            subject="[TEST] LogSphere alert destination test",
            body="This is a test notification from LogSphere. No alert has fired.",
            payload={"state": "TEST", "project_id": str(access.project_id), "at": now.isoformat()},
        )
        try:
            await asyncio.wait_for(sender.send(notification, config), 60.0)
        except Unavailable:
            raise
        except TimeoutError:
            raise Unavailable("The destination did not answer in time", retry_after=5) from None
        except PermanentDeliveryError as exc:
            raise Unprocessable(
                f"The destination rejected the test: {exc.category}", code="DESTINATION_REJECTED"
            ) from None
        except Exception as exc:
            logger.error("destination_test_failed", error_type=type(exc).__name__)
            raise Unprocessable("The destination rejected the test", code="DESTINATION_REJECTED") from None
        return {"delivered": True}

    @app.post("/v1/projects/{project_id}/notifications/redrive")
    async def redrive(project_id: UUID, token: Token) -> dict:
        """Requeue this project's dead notifications that failed for transient reasons."""
        from logsphere.notifications.worker import redrive_dead

        access = await authorize(token, project_id, write=True)
        return {"requeued": await redrive_dead(db, project_id=access.project_id)}

    return app
