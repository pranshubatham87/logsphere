"""The query API: search, single event, field discovery and aggregation.

Every request is authorized for exactly one project. The tenant and project
given to the store come only from the AccessContext. raw_event is returned only
by the single-event endpoint.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, TypeVar
from uuid import UUID

import structlog
from fastapi import Depends, FastAPI, Path, Query, Request

from logsphere.common.config import Settings
from logsphere.common.http import bearer_token, install_common
from logsphere.contracts.errors import (
    BadRequest,
    LogSphereError,
    NotFound,
    Unauthorized,
    Unavailable,
)
from logsphere.contracts.models import EVENT_ID_PATTERN, AccessContext, ProcessedEvent
from logsphere.contracts.ports import LogStore, ProjectAuthorizer
from logsphere.contracts.query import MAX_AGGREGATE_BUCKETS, Cursor, LogQuery
from logsphere.query.cursor import CursorCodec
from logsphere.query.runner import QueryRunner
from logsphere.query.schemas import AggregateRequest, FieldsRequest, SearchRequest, TimeRange

logger = structlog.get_logger("logsphere.query")

T = TypeVar("T")

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SUMMARY_FIELDS = (
    "event_id",
    "batch_id",
    "environment",
    "timestamp",
    "received_at",
    "ingested_at",
    "level",
    "level_original",
    "service",
    "message",
    "trace_id",
    "span_id",
    "request_id",
    "attributes",
)


@dataclass(frozen=True)
class QueryLimits:
    """Per instance protection limits. Plan limits come from the AccessContext."""

    timeout_seconds: float = 10.0
    max_concurrent_queries: int = 32
    authorize_timeout_seconds: float = 5.0
    ping_timeout_seconds: float = 2.0
    max_aggregate_rows: int = 10_000

    def __post_init__(self) -> None:
        if not 0 < self.timeout_seconds <= 60:
            raise ValueError("timeout_seconds must be in (0, 60]")
        if self.max_concurrent_queries < 1 or self.max_aggregate_rows < 1:
            raise ValueError("limits must be positive")
        if self.authorize_timeout_seconds <= 0 or self.ping_timeout_seconds <= 0:
            raise ValueError("timeouts must be positive")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _json_safe(value: Any) -> Any:
    """Stored customer data must never make a response impossible to encode."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {_json_safe(str(k)): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _event_body(event: ProcessedEvent, *, include_raw: bool = False) -> dict[str, Any]:
    # An allowlist: a new stored field is not exposed until it is added here.
    body = {name: _json_safe(getattr(event, name)) for name in _SUMMARY_FIELDS}
    body["level"] = event.level.value
    if include_raw:
        body["raw_event"] = _json_safe(event.raw_event)
    return body


def _applied_range(access: AccessContext, requested: TimeRange) -> tuple[datetime, datetime]:
    """Enforce the plan's maximum range, then cut the start at the retention limit."""
    if requested.end - requested.start > timedelta(hours=access.max_query_range_hours):
        raise BadRequest(
            f"Time range exceeds the plan limit of {access.max_query_range_hours} hours",
            code="QUERY_RANGE_TOO_LARGE",
        )
    start = max(requested.start, _utcnow() - timedelta(days=access.retention_days))
    if start >= requested.end:
        raise BadRequest(
            f"Time range is older than the {access.retention_days} day retention period",
            code="OUTSIDE_RETENTION",
        )
    return start, requested.end


def _bucket_count(start: datetime, end: datetime, interval_seconds: int) -> int:
    """Number of epoch aligned buckets that intersect [start, end)."""
    step = timedelta(seconds=interval_seconds)
    first = (start - _EPOCH) // step
    last = (end - timedelta(microseconds=1) - _EPOCH) // step
    return last - first + 1


def _query_info(started: float, start: datetime, end: datetime) -> dict[str, Any]:
    return {
        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        "time_range": {"from": start.isoformat(), "to": end.isoformat()},
    }


def _foreign_row() -> LogSphereError:
    logger.error("query_store_returned_foreign_row")
    return LogSphereError()


async def _token(request: Request) -> str:
    token = bearer_token(request)
    if token.startswith("ls_ingest_"):
        raise Unauthorized("Ingestion keys cannot be used here")
    return token


Token = Annotated[str, Depends(_token)]


def create_app(
    settings: Settings,
    *,
    authorizer: ProjectAuthorizer,
    store: LogStore,
    limits: QueryLimits | None = None,
) -> FastAPI:
    limits = limits or QueryLimits()
    app = FastAPI(title="LogSphere Query API")
    install_common(app, service="query", max_body_bytes=settings.max_request_bytes)
    codec = CursorCodec(settings.secret_key.get_secret_value())
    runner = QueryRunner(
        global_limit=limits.max_concurrent_queries, timeout_seconds=limits.timeout_seconds
    )
    app.state.query_runner = runner

    async def store_ready() -> None:
        await asyncio.wait_for(store.ping(), limits.ping_timeout_seconds)

    app.state.readiness_checks.append(store_ready)

    async def authorize(token: str, project_id: UUID) -> AccessContext:
        try:
            access = await asyncio.wait_for(
                authorizer.authorize(token, project_id), limits.authorize_timeout_seconds
            )
        except (TimeoutError, Unavailable) as exc:
            logger.warning("query_authorization_unavailable", error_type=type(exc).__name__)
            raise Unavailable("Authorization is temporarily unavailable", retry_after=1) from None
        except LogSphereError:
            raise
        except Exception as exc:
            logger.error("query_authorization_failed", error_type=type(exc).__name__)
            raise LogSphereError() from None
        if access.project_id != project_id:
            logger.error("query_authorizer_project_mismatch")
            raise LogSphereError()
        return access

    async def run(request: Request, access: AccessContext, call: Callable[[], Awaitable[T]]) -> T:
        return await runner.run(
            access.tenant_id, access.max_concurrent_queries, call, request.receive
        )

    @app.post("/v1/logs/search")
    async def search(body: SearchRequest, request: Request, token: Token) -> dict:
        access = await authorize(token, body.project_id)
        position: Cursor | None = None
        if body.cursor is not None:
            position = codec.decode(access.tenant_id, access.project_id, body, body.cursor)
        start, end = _applied_range(access, body.time_range)
        query = LogQuery(
            tenant_id=access.tenant_id,
            project_id=access.project_id,
            start=start,
            end=end,
            filters=body.filters,
            search_text=body.search_text,
            sort=body.sort,
            limit=body.limit,
            cursor=position,
            timeout_seconds=limits.timeout_seconds,
        )
        started = time.perf_counter()
        page = await run(request, access, lambda: store.search(query))
        events = page.events[: query.limit]
        if any(
            e.tenant_id != access.tenant_id or e.project_id != access.project_id for e in events
        ):
            raise _foreign_row()
        has_more = bool(events) and (page.has_more or len(page.events) > query.limit)
        next_cursor = None
        if has_more:
            last = events[-1]
            next_cursor = codec.encode(
                access.tenant_id,
                access.project_id,
                body,
                Cursor(timestamp=last.timestamp, event_id=last.event_id),
            )
        return {
            "data": [_event_body(e) for e in events],
            "pagination": {"next_cursor": next_cursor, "has_more": has_more},
            "query": _query_info(started, start, end),
        }

    @app.post("/v1/logs/fields")
    async def fields(body: FieldsRequest, request: Request, token: Token) -> dict:
        access = await authorize(token, body.project_id)
        start, end = _applied_range(access, body.time_range)
        started = time.perf_counter()
        found = await run(
            request,
            access,
            lambda: store.fields(access.tenant_id, access.project_id, start, end, body.limit),
        )
        return {
            "data": [_json_safe(f.model_dump(mode="python")) for f in found[: body.limit]],
            "query": _query_info(started, start, end),
        }

    @app.post("/v1/logs/aggregate")
    async def aggregate(body: AggregateRequest, request: Request, token: Token) -> dict:
        access = await authorize(token, body.project_id)
        start, end = _applied_range(access, body.time_range)
        if _bucket_count(start, end, body.interval_seconds) > MAX_AGGREGATE_BUCKETS:
            raise BadRequest(
                f"More than {MAX_AGGREGATE_BUCKETS} time buckets; use a larger interval",
                code="TOO_MANY_BUCKETS",
            )
        query = LogQuery(
            tenant_id=access.tenant_id,
            project_id=access.project_id,
            start=start,
            end=end,
            filters=body.filters,
            search_text=body.search_text,
            timeout_seconds=limits.timeout_seconds,
        )
        started = time.perf_counter()
        buckets = await run(
            request,
            access,
            lambda: store.aggregate(query, body.interval_seconds, body.group_by),
        )
        if len(buckets) > limits.max_aggregate_rows:
            raise BadRequest(
                "Aggregate result is too large; use a larger interval or add filters",
                code="AGGREGATE_RESULT_TOO_LARGE",
            )
        return {
            "data": [
                {
                    "bucket_start": b.bucket_start.isoformat(),
                    "group": _json_safe(b.group),
                    "count": b.count,
                }
                for b in buckets
            ],
            "interval_seconds": body.interval_seconds,
            "group_by": body.group_by,
            "query": _query_info(started, start, end),
        }

    @app.get("/v1/logs/{event_id}")
    async def get_event(
        event_id: Annotated[str, Path(pattern=EVENT_ID_PATTERN)],
        project_id: Annotated[UUID, Query()],
        request: Request,
        token: Token,
    ) -> dict:
        access = await authorize(token, project_id)
        started = time.perf_counter()
        event = await run(
            request,
            access,
            lambda: store.get_event(access.tenant_id, access.project_id, event_id),
        )
        if event is not None and (
            event.tenant_id != access.tenant_id
            or event.project_id != access.project_id
            or event.event_id != event_id
        ):
            raise _foreign_row()
        now = _utcnow()
        cutoff = now - timedelta(days=access.retention_days)
        if event is None or event.expires_at <= now or event.timestamp < cutoff:
            raise NotFound("Event not found")
        return {
            "data": _event_body(event, include_raw=True),
            "query": {"duration_ms": round((time.perf_counter() - started) * 1000, 2)},
        }

    return app
