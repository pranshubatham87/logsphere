"""Bounded execution of store calls.

Limits are held in this process only. With N query API instances an
organization can run up to N times its limit. A shared limiter would be needed
to make the limit global.

A slot is released when the store coroutine has actually finished, not when the
response is sent. A store that is slow to honour cancellation therefore keeps
its slot, so the limits bound real work. A store that hands work to a thread
and returns on cancellation must enforce LogQuery.timeout_seconds itself.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar
from uuid import UUID

import structlog
from prometheus_client import Counter

from logsphere.contracts.errors import (
    LogSphereError,
    QueryTimeout,
    RateLimited,
    StorageUnavailable,
    Unavailable,
)

logger = structlog.get_logger("logsphere.query")

T = TypeVar("T")

# Time given to a cancelled store call to finish before the response is sent anyway.
CANCEL_GRACE_SECONDS = 0.5

QUERY_ABORTED = Counter(
    "logsphere_query_aborted_total", "Queries rejected or abandoned", ["reason"]
)


class ClientDisconnected(LogSphereError):
    """The caller went away; nobody reads this response."""

    status = 499
    code = "CLIENT_CLOSED_REQUEST"


def _timeout_error() -> QueryTimeout:
    return QueryTimeout("The query took too long. Narrow the time range or add filters.")


async def _wait_for_disconnect(receive: Callable[[], Awaitable[dict]]) -> None:
    try:
        # At most the (empty) body message can come before the disconnect.
        for _ in range(3):
            message = await receive()
            if message["type"] == "http.disconnect":
                return
    except Exception:
        logger.warning("disconnect_watch_failed")
    # Disconnects cannot be observed here; the query timeout still applies.
    await asyncio.get_running_loop().create_future()


class QueryRunner:
    def __init__(self, *, global_limit: int, timeout_seconds: float) -> None:
        self.global_limit = global_limit
        self.timeout_seconds = timeout_seconds
        self.active = 0
        self._per_org: dict[UUID, int] = {}
        # Strong references: a cancelled call may outlive its request.
        self._tasks: set[asyncio.Task] = set()

    def active_for(self, organization: UUID) -> int:
        return self._per_org.get(organization, 0)

    def _acquire(self, organization: UUID, limit: int) -> None:
        # No await between the checks and the increments, so this is atomic on the loop.
        current = self._per_org.get(organization, 0)
        if current >= limit:
            QUERY_ABORTED.labels("organization_limit").inc()
            raise RateLimited(
                "Too many concurrent queries for this organization",
                code="CONCURRENT_QUERY_LIMIT",
                retry_after=1,
            )
        if self.active >= self.global_limit:
            QUERY_ABORTED.labels("global_limit").inc()
            raise Unavailable(
                "Query capacity is exhausted, retry shortly",
                code="QUERY_CAPACITY_EXCEEDED",
                retry_after=1,
            )
        self._per_org[organization] = current + 1
        self.active += 1

    def _release(self, organization: UUID) -> None:
        self.active -= 1
        remaining = self._per_org[organization] - 1
        if remaining:
            self._per_org[organization] = remaining
        else:
            del self._per_org[organization]

    async def run(
        self,
        organization: UUID,
        organization_limit: int,
        call: Callable[[], Awaitable[T]],
        receive: Callable[[], Awaitable[dict]],
    ) -> T:
        """Run one store call under the limits and the overall timeout.

        Only safe errors come out: store messages never reach the client.
        """
        self._acquire(organization, organization_limit)
        try:
            task: asyncio.Task[T] = asyncio.create_task(self._guarded(call))
        except BaseException:
            self._release(organization)
            raise

        def finished(done: asyncio.Task[Any]) -> None:
            self._tasks.discard(done)
            self._release(organization)
            if not done.cancelled():
                done.exception()  # mark as retrieved if nobody is waiting any more

        self._tasks.add(task)
        task.add_done_callback(finished)
        watcher = asyncio.create_task(_wait_for_disconnect(receive))
        try:
            done, _ = await asyncio.wait(
                {task, watcher}, timeout=self.timeout_seconds, return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            watcher.cancel()
            if not task.done():
                task.cancel()
        if task in done:
            if task.cancelled():
                raise LogSphereError()
            return task.result()
        disconnected = watcher in done
        QUERY_ABORTED.labels("client_disconnect" if disconnected else "timeout").inc()
        await asyncio.wait({task}, timeout=CANCEL_GRACE_SECONDS)
        if disconnected:
            raise ClientDisconnected("Client closed the request")
        raise _timeout_error()

    @staticmethod
    async def _guarded(call: Callable[[], Awaitable[T]]) -> T:
        try:
            return await call()
        except (QueryTimeout, TimeoutError):
            QUERY_ABORTED.labels("store_timeout").inc()
            raise _timeout_error() from None
        except Unavailable as exc:
            logger.warning("query_store_unavailable", error_type=type(exc).__name__)
            raise StorageUnavailable(
                "Log storage is temporarily unavailable", retry_after=exc.retry_after or 1
            ) from None
        except Exception as exc:
            # Only the type: store messages can contain SQL, addresses or customer data.
            logger.error("query_store_failed", error_type=type(exc).__name__)
            raise LogSphereError() from None
