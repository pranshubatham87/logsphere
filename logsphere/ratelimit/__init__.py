"""Token bucket rate limiters. See logsphere.contracts.ports.RateLimiter."""

from __future__ import annotations

from logsphere.common.config import Settings
from logsphere.contracts.ports import RateLimiter

__all__ = ["create_rate_limiter"]


def create_rate_limiter(settings: Settings) -> RateLimiter:
    if settings.ratelimit_backend == "redis":
        # Imported here because redis is an optional dependency.
        from logsphere.ratelimit.redis import RedisRateLimiter

        return RedisRateLimiter(settings.redis_url)
    from logsphere.ratelimit.memory import MemoryRateLimiter

    return MemoryRateLimiter()
