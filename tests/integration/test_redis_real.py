"""RedisRateLimiter against a real Redis. Skipped unless LOGSPHERE_TEST_REDIS_URL is set."""

import asyncio
import os
import time
import uuid

import pytest
from redis.asyncio import Redis

from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import BucketCost
from logsphere.ratelimit.redis import RedisRateLimiter

URL = os.environ.get("LOGSPHERE_TEST_REDIS_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not URL, reason="LOGSPHERE_TEST_REDIS_URL not set"),
]


def bucket(name="r", cost=1.0, rate=0.0, capacity=10.0) -> BucketCost:
    return BucketCost(name=name, cost=cost, rate=rate, capacity=capacity)


@pytest.fixture
async def limiter():
    prefix = f"logsphere:itest:{uuid.uuid4().hex}:"
    instance = RedisRateLimiter(URL, prefix=prefix, timeout_seconds=5)
    yield instance
    async for name in instance._client.scan_iter(match=prefix + "*"):
        await instance._client.delete(name)
    await instance.close()


async def test_refill_uses_the_server_clock(limiter):
    assert (await limiter.acquire("k", [bucket(cost=10, rate=20)])).allowed
    assert not (await limiter.acquire("k", [bucket(cost=5, rate=20)])).allowed
    await asyncio.sleep(0.4)  # real time: 20 tokens per second refill 8
    assert (await limiter.acquire("k", [bucket(cost=5, rate=20)])).allowed


async def test_retry_after_is_close_to_the_true_wait(limiter):
    await limiter.acquire("k", [bucket(cost=10, rate=2)])
    refused = await limiter.acquire("k", [bucket(cost=4, rate=2)])
    assert not refused.allowed
    assert 1.5 < refused.retry_after_seconds <= 2.0


async def test_script_is_reloaded_after_script_flush(limiter):
    await limiter.acquire("k", [bucket()])
    await limiter._client.script_flush()
    assert (await limiter.acquire("k", [bucket()])).allowed


async def test_ttl_is_never_shortened_by_a_faster_bucket(limiter):
    key = limiter._prefix + "k"
    await limiter.acquire("k", [bucket("slow", cost=10, rate=0.01, capacity=10)])
    long_ttl = await limiter._client.pttl(key)
    assert long_ttl > 900_000
    await limiter.acquire("k", [bucket("fast", cost=1, rate=1000, capacity=10)])
    assert await limiter._client.pttl(key) > long_ttl - 5_000


async def test_state_is_one_hash_so_cluster_slots_agree(limiter):
    await limiter.acquire("k", [bucket("a"), bucket("b")])
    assert await limiter._client.type(limiter._prefix + "k") == b"hash"


async def test_many_concurrent_clients_share_one_budget(limiter):
    other = RedisRateLimiter(URL, prefix=limiter._prefix, timeout_seconds=5)
    try:
        results = await asyncio.gather(
            *(
                (limiter if i % 2 else other).acquire("k", [bucket(rate=0.001, capacity=25)])
                for i in range(200)
            )
        )
    finally:
        await other.close()
    assert sum(r.allowed for r in results) == 25


async def test_a_corrupt_key_is_unavailable_not_a_crash(limiter):
    await limiter._client.set(limiter._prefix + "bad", "not a hash")
    with pytest.raises(Unavailable):
        await limiter.acquire("bad", [bucket()])
    # Other keys keep working.
    assert (await limiter.acquire("good", [bucket()])).allowed


async def test_fractional_and_large_values_round_trip(limiter):
    big = bucket(cost=0.1, rate=1e-9, capacity=1e12)
    for _ in range(5):
        assert (await limiter.acquire("k", [big])).allowed
    stored = await limiter._client.hgetall(limiter._prefix + "k")
    assert abs(float(stored[b"t:r"]) - (1e12 - 0.5)) < 1.0


async def test_unreachable_server_fails_fast():
    dead = RedisRateLimiter("redis://127.0.0.1:1/0", timeout_seconds=0.5)
    started = time.monotonic()
    with pytest.raises(Unavailable):
        await dead.acquire("k", [bucket()])
    assert time.monotonic() - started < 2
    await dead.close()


async def test_requests_are_refused_cleanly_when_the_server_stops_answering(limiter):
    client: Redis = limiter._client
    await client.client_pause(1500, "ALL")
    short = RedisRateLimiter(URL, prefix=limiter._prefix, timeout_seconds=0.3)
    try:
        with pytest.raises(Unavailable):
            await short.acquire("k", [bucket()])
    finally:
        await short.close()
        await asyncio.sleep(1.5)
