"""Quota decisions, including what happens when the shared limiter is down.

Fallback: the request is judged by a limiter local to this instance, with every rate
multiplied by fallback_fraction. Ingestion keeps working, a tenant stays bounded,
but the limit is no longer global: N instances allow up to N * fraction of the quota
(plus one burst each). Burst capacity is reduced by the same fraction, but never
below one maximum-size request, so a legitimate batch can still get through.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping, Sequence

import structlog

from logsphere.contracts.ports import BucketCost, RateDecision, RateLimiter
from logsphere.ingestion import metrics
from logsphere.ratelimit.memory import MemoryRateLimiter

logger = structlog.get_logger("logsphere.ingestion.quota")


class QuotaGuard:
    def __init__(
        self,
        limiter: RateLimiter,
        *,
        timeout_seconds: float,
        fallback_fraction: float,
        largest_costs: Mapping[str, float],
        retry_primary_seconds: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limiter = limiter
        self._fallback = MemoryRateLimiter()
        self._timeout = timeout_seconds
        self._fraction = fallback_fraction
        self._largest = dict(largest_costs)
        self._retry_after = retry_primary_seconds
        self._clock = clock
        self._down_until = 0.0

    async def acquire(self, key: str, costs: Sequence[BucketCost]) -> RateDecision:
        # While the limiter is known to be down, requests do not wait for its timeout.
        if self._clock() >= self._down_until:
            try:
                async with asyncio.timeout(self._timeout):
                    return await self._limiter.acquire(key, costs)
            except Exception as exc:
                self._down_until = self._clock() + self._retry_after
                logger.warning("rate_limiter_unavailable", error=type(exc).__name__)
        metrics.RATE_LIMITER_FALLBACKS.inc()
        return await self._fallback.acquire(key, [self._reduced(c) for c in costs])

    def _reduced(self, cost: BucketCost) -> BucketCost:
        floor = min(cost.capacity, self._largest.get(cost.name, 1.0))
        return BucketCost(
            name=cost.name,
            cost=cost.cost,
            rate=cost.rate * self._fraction,
            capacity=max(cost.capacity * self._fraction, floor),
        )
