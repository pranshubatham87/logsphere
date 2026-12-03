"""In-process token buckets.

For development, tests, and as the ingestion API's fallback. State is per process and
lost on restart, so N processes allow N times the limit. At most max_keys keys are
kept; the least recently used is evicted, which refills its buckets.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence

from logsphere.contracts.ports import BucketCost, RateDecision
from logsphere.ratelimit.common import MAX_RETRY_AFTER_SECONDS, check_costs


class MemoryRateLimiter:
    def __init__(
        self,
        *,
        max_keys: int = 10_000,
        max_buckets_per_key: int = 64,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_keys < 1 or max_buckets_per_key < 1:
            raise ValueError("limits must be positive")
        self.max_keys = max_keys
        self.max_buckets_per_key = max_buckets_per_key
        self._clock = clock
        self._lock = threading.Lock()
        # key -> bucket name -> (tokens, time of that reading)
        self._keys: OrderedDict[str, OrderedDict[str, tuple[float, float]]] = OrderedDict()

    def __len__(self) -> int:
        return len(self._keys)

    async def acquire(self, key: str, costs: Sequence[BucketCost]) -> RateDecision:
        check_costs(costs)
        with self._lock:
            now = self._clock()
            buckets = self._keys.get(key)
            if buckets is not None:
                self._keys.move_to_end(key)
            levels: list[float] = []
            denied: str | None = None
            wait = 0.0
            for c in costs:
                state = buckets.get(c.name) if buckets else None
                if state is None:
                    tokens = c.capacity
                else:
                    elapsed = max(0.0, now - state[1])
                    tokens = min(c.capacity, state[0] + elapsed * c.rate)
                levels.append(tokens)
                if c.cost > tokens:
                    needed = MAX_RETRY_AFTER_SECONDS
                    if c.cost <= c.capacity and c.rate > 0:
                        needed = min(needed, (c.cost - tokens) / c.rate)
                    if denied is None or needed > wait:
                        denied, wait = c.name, needed
            if denied is not None:
                return RateDecision(allowed=False, limit_name=denied, retry_after_seconds=wait)
            if not costs:
                return RateDecision(allowed=True)
            if buckets is None:
                buckets = self._keys[key] = OrderedDict()
                while len(self._keys) > self.max_keys:
                    self._keys.popitem(last=False)
            for c, tokens in zip(costs, levels, strict=True):
                buckets[c.name] = (tokens - c.cost, now)
                buckets.move_to_end(c.name)
            while len(buckets) > self.max_buckets_per_key:
                buckets.popitem(last=False)
            return RateDecision(allowed=True)

    async def close(self) -> None:
        with self._lock:
            self._keys.clear()
