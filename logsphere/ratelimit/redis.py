"""Token buckets shared through Redis.

Verified against real Redis 7.4.5 and 8.2.1 (tests/ratelimit, tests/integration/test_redis_real.py)
and fakeredis with Lua. Not verified on Redis Cluster, Sentinel or with TLS.

One Lua script refills, checks and takes every bucket of a key, so a call is atomic
and all-or-nothing. The buckets of a key live in one hash (safe for Redis Cluster).
Time comes from the Redis server, so instances with skewed clocks agree. A key
expires only after all its buckets would be full again, so expiry loses nothing.

Limits: state is only as durable as Redis; a restart or failover without persistence
refills buckets. Use maxmemory-policy noeviction or volatile-*, knowing that
evicting a limiter key refills it. The script is never retried by this client,
because a lost reply does not show whether tokens were taken.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

import structlog
from redis.asyncio import Redis
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import RedisError

from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import BucketCost, RateDecision
from logsphere.ratelimit.common import MAX_RETRY_AFTER_SECONDS, check_costs

logger = structlog.get_logger("logsphere.ratelimit.redis")

_MAX_TTL_MS = 7 * 24 * 3600 * 1000

_SCRIPT = """
-- Needed before Redis 7 to write after calling TIME.
if redis.replicate_commands then redis.replicate_commands() end
local key = KEYS[1]
local max_wait = tonumber(ARGV[1])
local max_ttl = tonumber(ARGV[2])
local time = redis.call('TIME')
local now = tonumber(time[1]) + tonumber(time[2]) / 1000000

local buckets = {}
local denied = 0
local wait = 0
for i = 3, #ARGV, 4 do
  local b = {
    name = ARGV[i],
    cost = tonumber(ARGV[i + 1]),
    rate = tonumber(ARGV[i + 2]),
    capacity = tonumber(ARGV[i + 3]),
  }
  local stored = redis.call('HMGET', key, 't:' .. b.name, 'u:' .. b.name)
  b.tokens = b.capacity
  if stored[1] and stored[2] then
    local elapsed = math.max(0, now - tonumber(stored[2]))
    b.tokens = math.min(b.capacity, tonumber(stored[1]) + elapsed * b.rate)
  end
  buckets[#buckets + 1] = b
  if b.cost > b.tokens then
    local needed = max_wait
    if b.cost <= b.capacity and b.rate > 0 then
      needed = math.min(max_wait, (b.cost - b.tokens) / b.rate)
    end
    if denied == 0 or needed > wait then
      denied = #buckets
      wait = needed
    end
  end
end

if denied > 0 then
  return {0, denied, string.format('%.6f', wait)}
end

local ttl = 1000
for _, b in ipairs(buckets) do
  local left = b.tokens - b.cost
  redis.call('HSET', key,
    't:' .. b.name, string.format('%.17g', left),
    'u:' .. b.name, string.format('%.17g', now))
  local refill = max_ttl
  if b.rate > 0 then
    refill = math.ceil((b.capacity - left) / b.rate * 1000) + 1000
  end
  ttl = math.max(ttl, math.min(max_ttl, refill))
end
-- Never shorten: another bucket of this key may need longer.
if redis.call('PTTL', key) < ttl then
  redis.call('PEXPIRE', key, ttl)
end
return {1, 0, '0'}
"""


class RedisRateLimiter:
    def __init__(
        self,
        url: str | None = None,
        *,
        client: Any = None,
        prefix: str = "logsphere:ratelimit:",
        timeout_seconds: float = 0.5,
    ) -> None:
        if (url is None) == (client is None):
            raise ValueError("give exactly one of url or client")
        self._owns_client = client is None
        if client is None:
            client = Redis.from_url(
                url,
                socket_timeout=timeout_seconds,
                socket_connect_timeout=timeout_seconds,
                retry=Retry(NoBackoff(), 0),
            )
        self._client = client
        self._prefix = prefix
        self._timeout = timeout_seconds
        self._script = client.register_script(_SCRIPT)

    async def acquire(self, key: str, costs: Sequence[BucketCost]) -> RateDecision:
        check_costs(costs)
        if not costs:
            return RateDecision(allowed=True)
        args: list[Any] = [MAX_RETRY_AFTER_SECONDS, _MAX_TTL_MS]
        for c in costs:
            args.extend((c.name, repr(float(c.cost)), repr(float(c.rate)), repr(float(c.capacity))))
        try:
            async with asyncio.timeout(self._timeout):
                allowed, denied, wait = await self._script(keys=[self._prefix + key], args=args)
        except (RedisError, OSError, TimeoutError) as exc:
            # The type only: Redis errors can contain the connection URL.
            logger.warning("ratelimit_redis_failed", error=type(exc).__name__)
            raise Unavailable("The rate limiter is unavailable", retry_after=1) from exc
        if int(allowed):
            return RateDecision(allowed=True)
        return RateDecision(
            allowed=False,
            limit_name=costs[int(denied) - 1].name,
            retry_after_seconds=float(wait),
        )

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()
