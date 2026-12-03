"""Blueprint tests 2, 3 and 4: duplicates, backpressure and storage outage."""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest

from logsphere.contracts.errors import StorageUnavailable
from logsphere.contracts.ports import PROCESSING_GROUP
from logsphere_sdk import LogSphereClient
from tests.e2e import harness
from tests.e2e.harness import expect, serve, time_range


def events(prefix: str, count: int) -> list[dict]:
    return [{"event_id": f"{prefix}-{i}", "message": f"{prefix} {i}"} for i in range(count)]


def ids(prefix: str, count: int) -> list[str]:
    return sorted(e["event_id"] for e in events(prefix, count))


class Crash(BaseException):
    """The process dies: no handler in the worker may catch it."""


class DiesBeforeCommit:
    """The real broker, except that the process dies instead of committing."""

    def __init__(self, broker) -> None:
        self._broker = broker
        self.died_on: list[tuple[int, int, int]] = []

    def __getattr__(self, name):
        return getattr(self._broker, name)

    async def commit(self, group, consumer_id, message):
        self.died_on.append((message.partition, message.offset, message.delivery_count))
        raise Crash

    async def release(self, group, consumer_id):
        """A dead process hands nothing back."""


class Recorder:
    """The real broker, noting what is delivered and committed."""

    def __init__(self, broker) -> None:
        self._broker = broker
        self.delivered: list[tuple[int, int, int]] = []

    def __getattr__(self, name):
        return getattr(self._broker, name)

    async def consume(self, group, consumer_id, **kwargs):
        messages = await self._broker.consume(group, consumer_id, **kwargs)
        self.delivered += [(m.partition, m.offset, m.delivery_count) for m in messages]
        return messages


# -- test 2: duplicate delivery ------------------------------------------------


async def test_crash_after_write_before_commit_leaves_one_visible_row(stack):
    tenant = await stack.tenant("dup")
    # No event ids from the client: the platform's ids must survive the redelivery.
    batch = [{"message": f"order {i}"} for i in range(5)]
    await stack.accept(tenant.key, batch)

    dying: list[DiesBeforeCommit] = []

    def wrap(broker):
        dying.append(DiesBeforeCommit(broker))
        return dying[0]

    # A crashed process releases nothing, so its lease has to run out.
    async with stack.worker(broker=wrap, lease=1.0, consumer_id="doomed") as doomed:
        with pytest.raises(Crash):
            await doomed.run_once()

    first = stack.rows("SELECT event_id, ingested_us FROM logs ORDER BY event_id")
    assert len(first) == 5, "the write happened before the crash"
    assert await stack.lag() == 1, "nothing was committed"

    watched: list[Recorder] = []

    def watch(broker):
        watched.append(Recorder(broker))
        return watched[0]

    started = time.monotonic()
    async with stack.worker(broker=watch, lease=1.0, consumer_id="successor") as successor:
        await stack.drain(successor, timeout=15)
    assert time.monotonic() - started < 10

    partition, offset, attempt = dying[0].died_on[0]
    assert watched[0].delivered[0] == (partition, offset, attempt + 1), "the same message again"
    assert stack.rows("SELECT event_id, ingested_us FROM logs ORDER BY event_id") == first
    visible = await stack.all_events(tenant)
    assert sorted(e["message"] for e in visible) == [f"order {i}" for i in range(5)]
    assert await stack.dead_letters() == []


async def test_http_retry_with_the_same_idempotency_key(stack):
    tenant = await stack.tenant("retry")
    batch = [{"message": "paid", "amount": 1}, {"message": "paid", "amount": 1}, {"message": "x"}]
    first = await stack.accept(tenant.key, batch, idempotency_key="pay-1")
    second = await stack.accept(tenant.key, batch, idempotency_key="pay-1")
    assert first["batch_id"] == second["batch_id"]
    await stack.drain()
    # A retry that arrives after the first copy was already stored.
    await stack.accept(tenant.key, batch, idempotency_key="pay-1")
    await stack.drain()
    stored = await stack.all_events(tenant)
    assert len(stored) == 3 and len({e["event_id"] for e in stored}) == 3
    # Other content under a reused key is new data, never silently discarded.
    await stack.accept(tenant.key, [{"message": "refund"}], idempotency_key="pay-1")
    await stack.drain()
    assert len(await stack.all_events(tenant)) == 4


class LosesFirstResponse(httpx.HTTPTransport):
    """The request reaches the real server; the answer is lost on the way back."""

    def __init__(self) -> None:
        super().__init__()
        self.requests: list[tuple[str, int]] = []

    def handle_request(self, request):
        response = super().handle_request(request)
        response.read()
        self.requests.append((request.headers["idempotency-key"], response.status_code))
        if len(self.requests) == 1:
            response.close()
            raise httpx.ReadError("connection lost", request=request)
        return response


async def test_sdk_retry_after_a_lost_response_creates_no_duplicate(stack):
    tenant = await stack.tenant("sdkretry")
    transport = LosesFirstResponse()
    async with serve(stack.apps["ingestion"]) as url:

        def send() -> tuple[bool, object]:
            with LogSphereClient(
                tenant.key, url, transport=transport, backoff_base=0.05, flush_interval=60
            ) as client:
                for i in range(20):
                    client.info(f"sdk {i}")
                return client.flush(timeout=20), client.stats()

        delivered, stats = await asyncio.to_thread(send)
    assert delivered and stats.sent == 20 and stats.retries == 1 and stats.dropped_total == 0
    assert [status for _, status in transport.requests] == [202, 202]
    assert len({key for key, _ in transport.requests}) == 1
    assert await stack.lag() == 2, "the broker really holds two copies"
    await stack.drain()
    messages = [e["message"] for e in await stack.all_events(tenant)]
    assert sorted(messages) == sorted(f"sdk {i}" for i in range(20))


# -- test 3: backpressure and quotas --------------------------------------------


async def test_flooding_tenant_is_limited_and_the_other_is_not(stack):
    noisy = await stack.tenant("noisy")
    quiet = await stack.tenant("quiet")
    # A second key and project must not buy the same organization more capacity.
    second = await stack.project(noisy.auth, noisy.org_id, "second")
    second_key = (await stack.api_key(noisy.auth, second))["key"]

    accepted, refusals = 0, []
    for i in range(10):
        response = await stack.ingest(noisy.key, events(f"flood{i}", 500))
        if response.status_code == 202:
            accepted += 500
        else:
            refusals.append(expect(response, 429))
    # Free plan: 200 events per second with a ten second burst.
    assert 2000 <= accepted <= 3000 and refusals
    for refusal in refusals:
        assert int(refusal.headers["retry-after"]) >= 1
        error = refusal.json()["error"]
        assert error["retryable"] is True and error["code"] == "RATE_LIMIT_EXCEEDED"
        assert error["details"]["limit"] in ("events", "bytes")
    expect(await stack.ingest(second_key, events("other-project", 500)), 429)

    for i in range(3):
        await stack.accept(quiet.key, events(f"quiet{i}", 100))
    assert await stack.lag() == accepted // 500 + 3, "refused batches were not queued"
    await stack.drain()
    assert len(stack.stored_ids(noisy.project_id)) == accepted
    assert len(stack.stored_ids(quiet.project_id)) == 300

    # Request rate: many tiny requests also end in 429, naming the limit.
    statuses = []
    for i in range(130):
        response = await stack.ingest(second_key, [{"message": "tiny"}])
        statuses.append(response.status_code)
    assert set(statuses) <= {202, 429} and 429 in statuses
    await stack.accept(quiet.key, [{"message": "still fine"}])


async def test_full_backlog_refuses_with_503_and_recovers(tmp_path):
    async with harness.platform(tmp_path, broker_max_backlog_messages=5, broker_max_tenant_share=1.0) as stack:
        tenant = await stack.tenant("backlog")
        for i in range(5):
            await stack.accept(tenant.key, events(f"kept{i}", 3))
        for i in range(4):
            response = expect(await stack.ingest(tenant.key, events(f"refused{i}", 3)), 503)
            body = response.json()
            assert body["error"]["code"] == "INGESTION_UNAVAILABLE"
            assert body["error"]["retryable"] is True and "accepted" not in body
            assert int(response.headers["retry-after"]) >= 1
        assert await stack.lag() == 5

        await stack.drain()
        await stack.accept(tenant.key, events("after", 3))
        await stack.drain()
        expected = sorted(sum((ids(f"kept{i}", 3) for i in range(5)), ids("after", 3)))
        assert stack.stored_ids(tenant.project_id) == expected
        assert await stack.dead_letters() == []


async def test_sdk_delivers_everything_once_the_backlog_drains(tmp_path):
    async with harness.platform(tmp_path, broker_max_backlog_messages=2, broker_max_tenant_share=1.0) as stack:
        tenant = await stack.tenant("patient")
        async with serve(stack.apps["ingestion"]) as url:
            client = LogSphereClient(
                tenant.key, url, max_batch_events=10, backoff_base=0.05, backoff_max=0.2,
                max_attempts=100, flush_interval=0.05,
            )
            try:
                for event in events("sdk", 40):
                    assert client.emit(event)
                async with asyncio.timeout(20):
                    while client.stats().retries < 1:
                        await asyncio.sleep(0.05)
                assert await stack.lag() == 2
                async with stack.worker() as worker:
                    async with asyncio.timeout(30):
                        while client.stats().sent < 40:
                            await worker.run_once(wait_seconds=0.05)
                    await stack.drain(worker)
            finally:
                await asyncio.to_thread(client.close, 5)
        assert client.stats().dropped_total == 0
        assert stack.stored_ids(tenant.project_id) == ids("sdk", 40)


async def test_one_tenant_cannot_use_up_the_whole_broker_backlog(tmp_path):
    """Blueprint section 12: "Do not let one tenant consume all available broker capacity."

    While workers are down, a tenant that stays inside its own quota keeps publishing.
    Another tenant must still be able to hand in a batch.
    """
    async with harness.platform(tmp_path, broker_max_backlog_messages=20) as stack:
        noisy = await stack.tenant("noisy")
        quiet = await stack.tenant("quiet")
        statuses = [
            (await stack.ingest(noisy.key, [{"message": "backlog"}])).status_code
            for _ in range(40)
        ]
        assert set(statuses) <= {202, 429, 503}
        response = await stack.ingest(quiet.key, [{"message": "one small batch"}])
        assert response.status_code == 202, (
            f"the other tenant got {response.status_code} after one tenant queued "
            f"{statuses.count(202)} of 20 broker slots"
        )


# -- test 4: storage outage -------------------------------------------------------


class Outage:
    """The real store behind a switch."""

    def __init__(self) -> None:
        self.down = True
        self.after_write = False  # the write lands but its answer is lost
        self.failures = 0
        self.error: Exception = StorageUnavailable("down")

    def wrap(self, store):
        outage = self

        class Faulty:
            def __getattr__(self, name):
                return getattr(store, name)

            async def write_batch(self, batch):
                if outage.down:
                    if outage.after_write:
                        await store.write_batch(batch)
                    outage.failures += 1
                    raise outage.error
                return await store.write_batch(batch)

        return Faulty()


@pytest.mark.parametrize(
    ("error", "after_write"),
    [
        (StorageUnavailable("down"), False),
        (OSError("disk gone"), False),
        (StorageUnavailable("answer lost"), True),
    ],
    ids=["unavailable", "unexpected-error", "lost-acknowledgement"],
)
async def test_storage_outage_loses_nothing_and_catches_up(stack, error, after_write):
    tenant = await stack.tenant("outage")
    outage = Outage()
    outage.error, outage.after_write = error, after_write
    for i in range(6):
        await stack.accept(tenant.key, events(f"before{i}", 4))

    async with stack.worker(store=outage.wrap, max_attempts=2) as worker:
        async with asyncio.timeout(20):
            while outage.failures < 15:
                assert await worker.run_once() == 0
                await asyncio.sleep(0.01)
        # Ingestion carries on while storage is down.
        for i in range(3):
            await stack.accept(tenant.key, events(f"during{i}", 4))
        for _ in range(10):
            assert await worker.run_once() == 0
            await asyncio.sleep(0.02)
        assert await stack.lag() == 9
        assert await stack.dead_letters() == []
        if not after_write:
            assert stack.stored_ids(tenant.project_id) == []

        outage.down = False
        await stack.drain(worker)

    expected = sorted(
        sum((ids(f"before{i}", 4) for i in range(6)), [])
        + sum((ids(f"during{i}", 4) for i in range(3)), [])
    )
    assert stack.stored_ids(tenant.project_id) == expected
    assert sorted(e["event_id"] for e in await stack.all_events(tenant)) == expected
    assert await stack.dead_letters() == []
    assert await stack.broker.lag(PROCESSING_GROUP) == 0


async def test_unreachable_real_store_is_reported_and_survived(tmp_path):
    """No wrapper: the log database path is a directory, so every store call fails."""
    blocked = tmp_path / "logs.db"
    blocked.mkdir()
    async with harness.platform(tmp_path) as stack:
        tenant = await stack.tenant("realoutage")
        await stack.accept(tenant.key, events("real", 5))
        async with stack.worker() as worker:
            for _ in range(5):
                assert await worker.run_once() == 0
                await asyncio.sleep(0.06)
            assert await stack.lag() == 1 and await stack.dead_letters() == []
            expect(await stack.query.get("/health/ready"), 503)
            expect(await stack.ingestion.get("/health/ready"), 200)
            response = expect(
                await stack.query.post(
                    "/v1/logs/search",
                    json={"project_id": tenant.project_id, "time_range": time_range()},
                    headers=tenant.auth,
                ),
                503,
            )
            assert response.json()["error"]["code"] == "STORAGE_UNAVAILABLE"
            assert "logs.db" not in response.text and str(tmp_path.name) not in response.text

            blocked.rmdir()
            await stack.drain(worker)
        assert len(await stack.all_events(tenant)) == 5
        expect(await stack.query.get("/health/ready"), 200)
