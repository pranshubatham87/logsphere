"""GET /v1/projects/{id}/usage: counters per hour or day for one project.

Authorization: any member role (viewer and above) of the project's organization.
Outsiders and unknown ids get the authorizer's NotFound (404), the same for both.
Ingestion keys are rejected (401).

Range rules: ``from`` (inclusive) and ``to`` (exclusive) are ISO 8601 timestamps; a
timestamp without offset is read as UTC. Defaults: ``to`` = now, ``from`` = 24 hours
(interval hour) or 30 days (interval day) before ``to``. The range is widened to whole
UTC buckets. At most MAX_HOURS hours (31 days) for hour, MAX_DAYS days (366) for day;
more is a 400. Every bucket in the range is returned, empty ones with zeros.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, Path, Query, Request
from sqlalchemy import select

from logsphere.common.http import bearer_token
from logsphere.contracts.errors import (
    BadRequest,
    LogSphereError,
    Unauthorized,
    Unavailable,
)
from logsphere.contracts.models import AccessContext
from logsphere.contracts.ports import ProjectAuthorizer
from logsphere.control_plane.db import Database
from logsphere.usage.tables import UsageHourly

logger = structlog.get_logger("logsphere.usage")

MAX_HOURS = 24 * 31
MAX_DAYS = 366
_DAY = timedelta(days=1)
_HOUR = timedelta(hours=1)


def _utcnow() -> datetime:
    return datetime.now(UTC)


async def _token(request: Request) -> str:
    token = bearer_token(request)
    if token.startswith("ls_ingest_"):
        raise Unauthorized("Ingestion keys cannot be used here")
    return token


def _floor(moment: datetime, step: timedelta) -> datetime:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    return epoch + ((moment - epoch) // step) * step


def _aware(moment: datetime) -> datetime:
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def _iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def create_router(
    authorizer: ProjectAuthorizer,
    database: Database,
    *,
    authorize_timeout_seconds: float = 5.0,
    query_timeout_seconds: float = 10.0,
    clock=_utcnow,
) -> APIRouter:
    router = APIRouter()

    async def authorize(token: str, project_id: UUID) -> AccessContext:
        try:
            access = await asyncio.wait_for(
                authorizer.authorize(token, project_id), authorize_timeout_seconds
            )
        except (TimeoutError, Unavailable) as exc:
            logger.warning("usage_authorization_unavailable", error_type=type(exc).__name__)
            raise Unavailable("Authorization is temporarily unavailable", retry_after=1) from None
        except LogSphereError:
            raise
        except Exception as exc:
            logger.error("usage_authorization_failed", error_type=type(exc).__name__)
            raise LogSphereError() from None
        if access.project_id != project_id:
            logger.error("usage_authorizer_project_mismatch")
            raise LogSphereError()
        return access

    @router.get("/v1/projects/{project_id}/usage")
    async def get_usage(
        project_id: Annotated[UUID, Path()],
        token: Annotated[str, Depends(_token)],
        start: Annotated[datetime | None, Query(alias="from")] = None,
        end: Annotated[datetime | None, Query(alias="to")] = None,
        interval: Annotated[Literal["hour", "day"], Query()] = "day",
    ) -> dict:
        # Authorize first: a caller must learn nothing about a project it cannot see,
        # not even whether its parameters would have been valid.
        access = await authorize(token, project_id)

        step = _DAY if interval == "day" else _HOUR
        limit = timedelta(days=MAX_DAYS) if interval == "day" else timedelta(hours=MAX_HOURS)
        now = clock()
        stop = _aware(end) if end is not None else now
        begin = _aware(start) if start is not None else stop - (
            timedelta(days=30) if interval == "day" else timedelta(hours=24)
        )
        if begin >= stop:
            raise BadRequest("'from' must be before 'to'", code="INVALID_RANGE")
        first = _floor(begin, step)
        last_exclusive = _floor(stop - timedelta(microseconds=1), step) + step
        if last_exclusive - first > limit:
            raise BadRequest(
                f"The range may cover at most {limit.days} days for interval {interval}",
                code="RANGE_TOO_LARGE",
            )

        try:
            async with asyncio.timeout(query_timeout_seconds):
                async with database.read() as session:
                    rows = (
                        await session.execute(
                            select(UsageHourly.hour_start, UsageHourly.events, UsageHourly.bytes)
                            .where(
                                UsageHourly.project_id == access.project_id,
                                UsageHourly.hour_start >= first,
                                UsageHourly.hour_start < last_exclusive,
                            )
                            .order_by(UsageHourly.hour_start)
                        )
                    ).all()
        except TimeoutError:
            raise Unavailable("Usage data is temporarily unavailable", retry_after=1) from None

        sums: dict[datetime, list[int]] = defaultdict(lambda: [0, 0])
        for hour_start, events, size in rows:
            cell = sums[_floor(hour_start, step)]
            cell[0] += events
            cell[1] += size

        data = []
        total_events = total_bytes = 0
        moment = first
        while moment < last_exclusive:
            events, size = sums.get(moment, (0, 0))
            data.append({"period_start": _iso(moment), "events": events, "bytes": size})
            total_events += events
            total_bytes += size
            moment += step
        return {
            "data": data,
            "totals": {"events": total_events, "bytes": total_bytes},
            "interval": interval,
            "range": {"from": _iso(first), "to": _iso(last_exclusive)},
            "plan": {
                "retention_days": access.retention_days,
                "max_query_range_hours": access.max_query_range_hours,
                "max_concurrent_queries": access.max_concurrent_queries,
            },
        }

    return router
