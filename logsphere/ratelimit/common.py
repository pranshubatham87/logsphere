"""Argument checks shared by the limiters."""

from __future__ import annotations

import math
from collections.abc import Sequence

from logsphere.contracts.ports import BucketCost

# Reported when waiting would never help (cost above capacity, or no refill).
MAX_RETRY_AFTER_SECONDS = 3600.0
MAX_BUCKETS_PER_CALL = 16


def check_costs(costs: Sequence[BucketCost]) -> None:
    if len(costs) > MAX_BUCKETS_PER_CALL:
        raise ValueError("too many buckets in one call")
    if len({c.name for c in costs}) != len(costs):
        raise ValueError("bucket names must be unique within a call")
    for c in costs:
        if not all(math.isfinite(v) and v >= 0 for v in (c.cost, c.rate, c.capacity)):
            raise ValueError("cost, rate and capacity must be finite and not negative")
