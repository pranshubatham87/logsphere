"""Both limiters. Redis runs on fakeredis with real Lua, not on a Redis server."""

import asyncio
import os
import threading
import uuid

import fakeredis
import pytest

from redis.asyncio import Redis

from logsphere.common.config import Settings
from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import BucketCost, RateLimiter
from logsphere.ratelimit import create_rate_limiter
from logsphere.ratelimit.memory import MemoryRateLimiter
from logsphere.ratelimit.redis import RedisRateLimiter


def cost(name="r", amount=1.0, rate=0.0, capacity=10.0) -> BucketCost:
    return BucketCost(name=name, cost=amount, rate=rate, capacity=capacity)


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


class Harness:
    """A limiter plus a way to let time pass without sleeping."""

    def __init__(self, kind: str) -> None:
        if kind == "memory":
            self.clock = Clock()
            self.limiter = MemoryRateLimiter(clock=self.clock)
            self.client = None
        elif kind == "real-redis":
            self.client = Redis.from_url(os.environ["LOGSPHERE_TEST_REDIS_URL"])
            # A private prefix keeps tests apart on a shared server.
            self.limiter = RedisRateLimiter(
                client=self.client,
                timeout_seconds=5,
                prefix=f"logsphere:test:{uuid.uuid4().hex}:",
            )
        else:
            self.client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer())
            self.limiter = RedisRateLimiter(client=self.client, timeout_seconds=5)

    async def advance(self, key: str, seconds: float) -> None:
        if self.client is None:
            self.clock.now += seconds
            return
        # The script reads the server clock, so age the stored readings instead.
        name = self.limiter._prefix + key
        for field, value in (await self.client.hgetall(name)).items():
            if field.startswith(b"u:"):
                await self.client.hset(name, field, repr(float(value) - seconds))


REAL_REDIS = os.environ.get("LOGSPHERE_TEST_REDIS_URL", "")


@pytest.fixture(
    params=[
        "memory",
        "redis",
        pytest.param(
            "real-redis",
            marks=[
                pytest.mark.integration,
                pytest.mark.skipif(not REAL_REDIS, reason="LOGSPHERE_TEST_REDIS_URL not set"),
            ],
        ),
    ]
)
async def harness(request):
    h = Harness(request.param)
    yield h
    if request.param == "real-redis":
        async for name in h.client.scan_iter(match=h.limiter._prefix + "*"):
            await h.client.delete(name)
    await h.limiter.close()
    if h.client is not None:
        await h.client.aclose()


async def test_takes_until_empty_then_reports_wait(harness):
    limiter = harness.limiter
    assert isinstance(limiter, RateLimiter)
    for _ in range(10):
        assert (await limiter.acquire("k", [cost(rate=0.001)])).allowed
    refused = await limiter.acquire("k", [cost(rate=0.001)])
    assert not refused.allowed and refused.limit_name == "r"
    assert 990 < refused.retry_after_seconds <= 1000


async def test_refills_at_rate_and_stops_at_capacity(harness):
    limiter = harness.limiter
    bucket = cost(amount=10, rate=2.0)
    assert (await limiter.acquire("k", [bucket])).allowed
    await harness.advance("k", 3)
    assert not (await limiter.acquire("k", [cost(amount=8, rate=2.0)])).allowed
    assert (await limiter.acquire("k", [cost(amount=6, rate=2.0)])).allowed
    await harness.advance("k", 10_000)
    assert not (await limiter.acquire("k", [cost(amount=10.5, rate=2.0)])).allowed
    assert (await limiter.acquire("k", [bucket])).allowed


async def test_all_or_nothing_across_buckets(harness):
    limiter = harness.limiter
    refused = await limiter.acquire(
        "k", [cost("requests", 1, capacity=5), cost("bytes", 11, capacity=10)]
    )
    assert not refused.allowed and refused.limit_name == "bytes"
    assert (await limiter.acquire("k", [cost("bytes", 8, capacity=10)])).allowed
    refused = await limiter.acquire(
        "k", [cost("requests", 1, capacity=5), cost("bytes", 8, capacity=10)]
    )
    assert refused.limit_name == "bytes"
    # Neither refusal took a request token.
    assert (await limiter.acquire("k", [cost("requests", 5, capacity=5)])).allowed


async def test_cost_above_capacity_is_always_refused(harness):
    decision = await harness.limiter.acquire("k", [cost(amount=11, rate=1_000)])
    assert not decision.allowed and decision.retry_after_seconds == 3600
    empty = await harness.limiter.acquire("k", [cost(amount=1, rate=0, capacity=0)])
    assert not empty.allowed


async def test_concurrent_callers_never_exceed_capacity(harness):
    results = await asyncio.gather(
        *(harness.limiter.acquire("k", [cost(), cost("other", capacity=15)]) for _ in range(60))
    )
    assert sum(r.allowed for r in results) == 10
    assert (await harness.limiter.acquire("k", [cost("other", 5, capacity=15)])).allowed


async def test_keys_are_isolated(harness):
    assert (await harness.limiter.acquire("tenant-a", [cost(amount=10)])).allowed
    assert not (await harness.limiter.acquire("tenant-a", [cost()])).allowed
    assert (await harness.limiter.acquire("tenant-b", [cost(amount=10)])).allowed


async def test_invalid_costs_are_rejected(harness):
    with pytest.raises(ValueError):
        await harness.limiter.acquire("k", [cost(amount=-1)])
    with pytest.raises(ValueError):
        await harness.limiter.acquire("k", [cost(rate=float("nan"))])
    with pytest.raises(ValueError):
        await harness.limiter.acquire("k", [cost(), cost()])
    assert (await harness.limiter.acquire("k", [])).allowed


async def test_memory_limiter_bounds_keys_and_buckets():
    limiter = MemoryRateLimiter(max_keys=100, max_buckets_per_key=3)
    assert (await limiter.acquire("busy", [cost(amount=10)])).allowed
    for i in range(1_000):
        await limiter.acquire(f"k{i}", [cost()])
        if i % 50 == 0:
            await limiter.acquire("busy", [cost()])  # recently used, so kept
    assert len(limiter) == 100
    assert not (await limiter.acquire("busy", [cost()])).allowed
    for i in range(10):
        await limiter.acquire("many", [cost(f"b{i}")])
    assert len(limiter._keys["many"]) == 3


def test_memory_limiter_is_exact_across_threads():
    limiter = MemoryRateLimiter()
    allowed: list[bool] = []

    def run():
        async def go():
            for _ in range(200):
                allowed.append((await limiter.acquire("k", [cost(capacity=100)])).allowed)

        asyncio.run(go())

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert len(allowed) == 800 and sum(allowed) == 100


async def test_redis_instances_share_one_budget():
    server = fakeredis.FakeServer()
    clients = [fakeredis.FakeAsyncRedis(server=server) for _ in range(3)]
    limiters = [RedisRateLimiter(client=c, timeout_seconds=5) for c in clients]
    results = await asyncio.gather(*(limiters[i % 3].acquire("k", [cost()]) for i in range(45)))
    assert sum(r.allowed for r in results) == 10
    for client in clients:
        await client.aclose()


async def test_redis_keys_expire_only_after_a_full_refill():
    client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer())
    limiter = RedisRateLimiter(client=client, timeout_seconds=5)
    name = "logsphere:ratelimit:k"
    await limiter.acquire("k", [cost("slow", 10, rate=0.1)])  # full again in 100 s
    ttl = await client.pttl(name)
    assert 100_000 <= ttl <= 101_000
    await limiter.acquire("k", [cost("fast", 1, rate=100)])
    assert await client.pttl(name) > 99_000  # a quick bucket must not shorten it
    await limiter.acquire("never", [cost(rate=0)])
    assert 0 < await client.pttl("logsphere:ratelimit:never") <= 7 * 86_400_000
    await client.aclose()


async def test_redis_script_survives_a_script_flush():
    client = fakeredis.FakeAsyncRedis(server=fakeredis.FakeServer())
    limiter = RedisRateLimiter(client=client, timeout_seconds=5)
    assert (await limiter.acquire("k", [cost()])).allowed
    await client.script_flush()
    assert (await limiter.acquire("k", [cost()])).allowed
    await client.aclose()


async def test_redis_outage_is_unavailable():
    server = fakeredis.FakeServer()
    client = fakeredis.FakeAsyncRedis(server=server)
    limiter = RedisRateLimiter(client=client, timeout_seconds=1)
    server.connected = False
    with pytest.raises(Unavailable):
        await limiter.acquire("k", [cost()])
    await client.aclose()


async def test_unreachable_redis_url_fails_fast_without_leaking_it():
    limiter = RedisRateLimiter("redis://user:canary-password@127.0.0.1:1/0", timeout_seconds=0.3)
    started = asyncio.get_running_loop().time()
    with pytest.raises(Unavailable) as caught:
        await limiter.acquire("k", [cost()])
    assert asyncio.get_running_loop().time() - started < 3
    assert "canary" not in caught.value.message
    await limiter.close()


async def test_factory_selects_backend():
    base = {"_env_file": None, "env": "test", "secret_key": "x" * 32}
    memory = create_rate_limiter(Settings(**base))
    shared = create_rate_limiter(
        Settings(**base, ratelimit_backend="redis", redis_url="redis://localhost:6379/0")
    )
    assert isinstance(memory, MemoryRateLimiter) and isinstance(shared, RedisRateLimiter)
    await shared.close()
    with pytest.raises(ValueError):
        RedisRateLimiter()


@pytest.mark.integration
@pytest.mark.skipif(
    not os.environ.get("LOGSPHERE_TEST_REDIS_URL"), reason="LOGSPHERE_TEST_REDIS_URL is not set"
)
async def test_real_redis_is_atomic_and_expires():
    limiters = [
        RedisRateLimiter(os.environ["LOGSPHERE_TEST_REDIS_URL"], timeout_seconds=5)
        for _ in range(2)
    ]
    key = f"test-{uuid.uuid4().hex}"
    try:
        results = await asyncio.gather(
            *(limiters[i % 2].acquire(key, [cost(rate=0.01)]) for i in range(40))
        )
        assert sum(r.allowed for r in results) == 10
        assert await limiters[0]._client.pttl(f"logsphere:ratelimit:{key}") > 0
    finally:
        await limiters[0]._client.delete(f"logsphere:ratelimit:{key}")
        for limiter in limiters:
            await limiter.close()
