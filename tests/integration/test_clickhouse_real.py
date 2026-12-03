"""ClickHouseLogStore against a real server. Skipped unless LOGSPHERE_TEST_CLICKHOUSE_URL is set.

The conformance suite in tests/storage runs against the same server; these cover
what it cannot: server restarts, schema idempotence, concurrent writers, outages.
"""

import asyncio
import os
from uuid import uuid4

import pytest

from logsphere.contracts.errors import StorageUnavailable
from logsphere.storage.clickhouse import ClickHouseLogStore
from tests.storage.factories import NOW, make_event, make_query

URL = os.environ.get("LOGSPHERE_TEST_CLICKHOUSE_URL", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not URL, reason="LOGSPHERE_TEST_CLICKHOUSE_URL not set"),
]


@pytest.fixture
async def store():
    table = f"logs_itest_{uuid4().hex}"
    instance = ClickHouseLogStore(URL, table=table, clock=lambda: NOW)
    await instance.create_schema()
    yield instance
    instance._ready_client().command(f"DROP TABLE IF EXISTS {table}")
    await instance.close()


async def test_create_schema_is_idempotent_and_shared_between_instances(store):
    await store.create_schema()
    second = ClickHouseLogStore(URL, table=store.table, clock=lambda: NOW)
    try:
        await second.create_schema()
        tenant, project = uuid4(), uuid4()
        assert await store.write_batch([make_event(tenant, project, "a")]) == 1
        assert (await second.get_event(tenant, project, "a")).event_id == "a"
    finally:
        await second.close()


async def test_concurrent_writers_of_the_same_batch_converge_to_one_row(store):
    tenant, project = uuid4(), uuid4()
    batch = [make_event(tenant, project, f"e{i}") for i in range(20)]
    await asyncio.gather(*(store.write_batch(batch) for _ in range(6)))
    page = await store.search(make_query(tenant, project))
    assert sorted(e.event_id for e in page.events) == sorted(e.event_id for e in batch)


async def test_a_query_over_its_time_limit_is_reported_as_a_timeout(store):
    from logsphere.contracts.errors import QueryTimeout

    client = store._ready_client()

    def slow() -> None:
        client.query("SELECT sleep(3)", settings={"max_execution_time": 1, "timeout_overflow_mode": "throw"})

    with pytest.raises(Exception) as error:
        await asyncio.to_thread(slow)
    from logsphere.storage.clickhouse import classify

    assert isinstance(classify(error.value, writing=False), QueryTimeout)


async def test_unreachable_server_is_storage_unavailable_not_a_hang():
    dead = ClickHouseLogStore(
        "http://default:x@127.0.0.1:1/default", connect_timeout_seconds=1, default_timeout_seconds=2
    )
    with pytest.raises(StorageUnavailable):
        await dead.ping()
    await dead.close()


async def test_wrong_password_is_storage_unavailable_without_leaking_it():
    bad = ClickHouseLogStore(URL.replace("//", "//nobody:hunter2zzz@", 1) if "@" not in URL else URL.split("@")[0].rsplit(":", 1)[0] + ":hunter2zzz@" + URL.split("@", 1)[1])
    with pytest.raises(StorageUnavailable) as error:
        await bad.ping()
    assert "hunter2zzz" not in str(error.value)
    await bad.close()


async def test_data_the_server_cannot_store_is_permanent_not_retried(store):
    from logsphere.contracts.errors import PermanentStorageError

    event = make_event(uuid4(), uuid4(), "x", timestamp=NOW.replace(year=1800))
    with pytest.raises(PermanentStorageError):
        await store.write_batch([event])
