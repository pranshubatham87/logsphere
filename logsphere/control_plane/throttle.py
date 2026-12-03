"""Attempt limits stored in the metadata database, so all instances share them.

An attempt is counted before the guarded work runs, so concurrent requests cannot
exceed a limit.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from datetime import datetime

from prometheus_client import Counter
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from logsphere.contracts.errors import Conflict, RateLimited, Unavailable
from logsphere.control_plane.context import ControlPlane, Limit
from logsphere.control_plane.tables import AuthThrottle

THROTTLED = Counter("logsphere_control_throttled_total", "Refused attempts", ["limit"])


def bucket_key(ctx: ControlPlane, name: str, subject: str) -> str:
    return ctx.secrets.digest("throttle", f"{name}\x00{subject}")


async def _take(session: AsyncSession, key: str, limit: Limit, now: datetime) -> float | None:
    """Count one attempt. Return None if allowed, else seconds until the window ends."""
    counted = await session.execute(
        update(AuthThrottle)
        .where(
            AuthThrottle.key == key,
            AuthThrottle.window_ends_at > now,
            AuthThrottle.count < limit.attempts,
        )
        .values(count=AuthThrottle.count + 1)
    )
    if counted.rowcount == 1:
        return None
    row = (
        await session.execute(
            select(AuthThrottle.window_ends_at, AuthThrottle.count).where(AuthThrottle.key == key)
        )
    ).first()
    if row is not None and row.window_ends_at > now:
        if row.count < limit.attempts:
            raise Conflict("The counter changed concurrently")  # PostgreSQL: retry
        return max(1.0, math.ceil((row.window_ends_at - now).total_seconds()))
    # No live window. Expired rows (including this key's) are removed here.
    await session.execute(delete(AuthThrottle).where(AuthThrottle.window_ends_at <= now))
    session.add(AuthThrottle(key=key, count=1, window_ends_at=now + limit.window))
    await session.flush()
    return None


async def enforce(ctx: ControlPlane, checks: Sequence[tuple[str, str, Limit]]) -> None:
    """checks are (limit name, subject, limit), tried in order. Raise RateLimited."""
    for name, subject, limit in checks:
        key = bucket_key(ctx, name, subject)
        for _ in range(3):
            try:
                async with ctx.db.transaction() as session:
                    wait = await _take(session, key, limit, ctx.clock())
                break
            except Conflict:
                continue  # another request created the row first
        else:
            raise Unavailable("Could not check the attempt limit", retry_after=1)
        if wait is not None:
            THROTTLED.labels(name).inc()
            raise RateLimited("Too many attempts, try again later", retry_after=wait)


async def clear(session: AsyncSession, keys: Sequence[str]) -> None:
    await session.execute(delete(AuthThrottle).where(AuthThrottle.key.in_(keys)))
