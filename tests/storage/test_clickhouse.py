"""ClickHouse adapter against a fake client. No real server is involved."""

import asyncio
import re
import threading
from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import clickhouse_connect
import pytest
from clickhouse_connect.driver.binding import bind_query
from clickhouse_connect.driver.exceptions import DatabaseError, DataError, OperationalError

from logsphere.common.config import Settings
from logsphere.contracts.errors import (
    BadRequest,
    PermanentStorageError,
    QueryTimeout,
    StorageUnavailable,
)
from logsphere.contracts.ports import LogStore
from logsphere.contracts.query import Cursor, SortOrder
from logsphere.storage import create_log_store
from logsphere.storage.clickhouse import (
    COLUMN_TYPES,
    COLUMNS,
    DDL,
    ClickHouseLogStore,
    compile_search,
)
from logsphere.storage.common import to_micros
from tests.storage.factories import NOW, make_event, make_query

EVIL = "zz'; DROP TABLE logs; -- {x:String} %s \\"


class FakeClient:
    def __init__(self, *results):
        self.queries: list[SimpleNamespace] = []
        self.inserts: list[SimpleNamespace] = []
        self.commands: list[SimpleNamespace] = []
        self.results = list(results)
        self.error: Exception | None = None
        self.block: threading.Event | None = None
        self.closed = False

    def query(self, sql, parameters=None, settings=None):
        if self.block:
            self.block.wait(5)
        if self.error:
            raise self.error
        self.queries.append(SimpleNamespace(sql=sql, parameters=parameters, settings=settings))
        return SimpleNamespace(result_rows=self.results.pop(0) if self.results else [])

    def insert(self, table, data, **options):
        if self.error:
            raise self.error
        self.inserts.append(SimpleNamespace(table=table, data=data, **options))

    def command(self, sql, parameters=None, settings=None):
        if self.error:
            raise self.error
        self.commands.append(SimpleNamespace(sql=sql, parameters=parameters, settings=settings))

    def close(self):
        self.closed = True


def make_store(client, **options) -> ClickHouseLogStore:
    options.setdefault("auto_create_schema", False)
    return ClickHouseLogStore(client=client, clock=lambda: NOW, **options)


@pytest.fixture
def ids():
    return uuid4(), uuid4()


def placeholders(sql: str) -> set[str]:
    return set(re.findall(r"\{(\w+):", sql))


def stored_row(event):
    """The row shape that the SELECT list returns."""
    return (
        event.tenant_id, event.project_id, event.event_id, event.batch_id, event.environment,
        to_micros(event.timestamp), to_micros(event.received_at), to_micros(event.ingested_at),
        to_micros(event.expires_at), event.level.value, event.level_original, event.service,
        event.message, event.trace_id, event.span_id, event.request_id, event.raw_event,
        '{"a":1}',
    )


def test_ddl_deduplicates_by_identity_and_is_durable():
    ddl = " ".join(DDL.format(table="logs").split())
    assert "ENGINE = ReplacingMergeTree(expires_at)" in ddl
    assert "ORDER BY (tenant_id, project_id, timestamp, event_id)" in ddl
    # The partition derives from the sort key, so duplicates always share one.
    assert "PARTITION BY toYYYYMM(timestamp)" in ddl
    assert "fsync_after_insert = 1" in ddl and "TTL toDateTime(expires_at)" in ddl
    for column, kind in zip(COLUMNS, COLUMN_TYPES, strict=True):
        assert f"{column} {kind}" in ddl


def test_search_binds_every_value_server_side(ids):
    query = make_query(
        *ids,
        ("service", "equals", EVIL),
        ("level", "in", ("ERROR", EVIL)),
        ("message", "contains", EVIL),
        ("trace_id", "exists"),
        ("attributes.a-b.c", "equals", EVIL),
        ("attributes.n", "gt", 424242),
        ("attributes.m", "in", (True, 7.5, 9)),
        ("attributes.q", "not_equals", False),
        ("attributes.r", "contains", EVIL),
        search_text=EVIL,
        cursor=Cursor(timestamp=NOW, event_id=EVIL),
        limit=25,
    )
    sql, params = compile_search("logs", query, 123)
    for forbidden in ("DROP", "424242", "a-b", str(ids[0]), str(ids[1])):
        assert forbidden not in sql
    assert placeholders(sql) == set(params)
    assert "FROM logs FINAL WHERE tenant_id = {tenant_id:UUID} AND project_id = {project_id:UUID}" in sql
    assert "expires_at > fromUnixTimestamp64Micro({now_us:Int64}, 'UTC')" in sql
    assert "ORDER BY timestamp DESC, event_id DESC LIMIT 1 BY event_id LIMIT" in sql
    assert "(timestamp, event_id) < (" in sql
    assert params["tenant_id"] == str(ids[0]) and params["now_us"] == 123
    # limit + 1, a path segment, and string lists travel as parameters.
    assert 26 in params.values() and "a-b" in params.values()
    assert ["ERROR", EVIL] in params.values() and [EVIL] in params.values()
    # The installed driver binds all of them as server parameters, not by formatting.
    bound_sql, bound = bind_query(sql, params)
    assert bound_sql == sql
    assert set(bound) == {f"param_{name}" for name in params}


def test_ascending_cursor_and_type_strict_attribute_sql(ids):
    query = make_query(
        *ids, ("attributes.v", "equals", True), sort=SortOrder.ASC,
        cursor=Cursor(timestamp=NOW, event_id="e"),
    )
    sql, _ = compile_search("logs", query, 0)
    assert "(timestamp, event_id) > (" in sql and "ORDER BY timestamp ASC, event_id ASC" in sql
    assert "= 'Bool' AND JSONExtractBool(" in sql and "JSONExtractInt" not in sql
    text_sql, _ = compile_search("logs", make_query(*ids, ("attributes.v", "equals", "1")), 0)
    assert "= 'String' AND JSONExtractString(" in text_sql and "JSONExtractInt" not in text_sql
    missing, _ = compile_search("logs", make_query(*ids, ("attributes.v", "not_equals", "1")), 0)
    assert "JSONHas(" in missing and "AND NOT (" in missing
    # An integer beyond 64 bits is compared only as a float: no Int64 parameter overflows.
    _, params = compile_search("logs", make_query(*ids, ("attributes.v", "equals", 10**30)), 0)
    assert 10**30 not in [v for v in params.values() if type(v) is int]
    assert 1e30 in params.values()


async def test_search_limits_resources_and_maps_rows(ids):
    events = [make_event(*ids, f"e{i}") for i in range(3)]
    client = FakeClient([stored_row(e) for e in events])
    store = make_store(client)
    assert isinstance(store, LogStore)
    page = await store.search(make_query(*ids, limit=2, timeout_seconds=2.5))
    assert page.has_more and [e.event_id for e in page.events] == ["e0", "e1"]
    assert page.events[0].timestamp == events[0].timestamp and page.events[0].attributes == {"a": 1}
    settings = client.queries[0].settings
    assert settings["max_execution_time"] == 3
    for name in ("max_result_rows", "max_rows_to_read", "max_memory_usage"):
        assert settings[name] > 0
    assert settings["result_overflow_mode"] == settings["read_overflow_mode"] == "throw"
    assert settings["timeout_overflow_mode"] == "throw"
    await store.close()
    assert not client.closed  # the caller owns an injected client


async def test_write_skips_visible_ids_and_inserts_synchronously(ids):
    other = (uuid4(), uuid4())
    client = FakeClient([("old",)], [])
    store = make_store(client)
    events = [
        make_event(*ids, "old"), make_event(*ids, "new", attributes={"k": {"n": 1}}),
        make_event(*ids, "new", message="repeat in batch"), make_event(*other, "old"),
    ]
    assert await store.write_batch(events) == 2
    assert [q.parameters["tenant_id"] for q in client.queries] == [str(ids[0]), str(other[0])]
    assert client.queries[0].parameters["ids"] == ["old", "new"]
    assert "old" not in client.queries[0].sql and "expires_at >" in client.queries[0].sql
    (insert,) = client.inserts
    assert insert.settings == {"async_insert": 0, "wait_end_of_query": 1}
    assert insert.column_names == list(COLUMNS) and insert.column_type_names == list(COLUMN_TYPES)
    rows = [dict(zip(COLUMNS, row, strict=True)) for row in insert.data]
    assert [(r["tenant_id"], r["event_id"]) for r in rows] == [(ids[0], "new"), (other[0], "old")]
    assert rows[0]["message"] == "hello" and rows[0]["timestamp"] == to_micros(events[1].timestamp)
    assert rows[0]["field_names"] == ["attributes.k.n"] and rows[0]["field_types"] == ["number"]
    await store.close()


async def test_all_duplicates_means_no_insert_and_expiry_is_clamped(ids):
    client = FakeClient([("a",)], [])
    store = make_store(client)
    assert await store.write_batch([make_event(*ids, "a")]) == 0
    assert client.inserts == []
    await store.write_batch([make_event(*ids, "far", expires_at=NOW + timedelta(days=60_000))])
    expires = client.inserts[0].data[0][COLUMNS.index("expires_at")]
    assert expires < 2**32 * 1_000_000
    await store.close()


async def test_schema_is_created_once_before_use(ids):
    client = FakeClient()
    store = make_store(client, auto_create_schema=True, table="db1.events")
    await store.write_batch([make_event(*ids)])
    await store.ping()
    assert len(client.commands) == 1
    assert "CREATE TABLE IF NOT EXISTS db1.events" in client.commands[0].sql
    await store.close()
    for bad in ("logs; DROP TABLE x", "a.b.c", "", "1logs"):
        with pytest.raises(ValueError):
            ClickHouseLogStore("http://localhost:8123", table=bad)


async def test_fields_aggregate_and_delete_are_scoped_and_parameterized(ids):
    client = FakeClient(
        [(2, 0, 0, 0, 0, 0, 0, 0)],
        [("attributes.n", ["number"], 2)],
        [(to_micros(NOW), "ERROR", 4)],
        [(3,)],
        [(0,)],
    )
    store = make_store(client)
    fields = await store.fields(*ids, NOW - timedelta(1), NOW, 10)
    assert [(f.name, f.count) for f in fields] == [("level", 2), ("attributes.n", 2)]
    (bucket,) = await store.aggregate(make_query(*ids), 3600, "level")
    assert (bucket.bucket_start, bucket.group, bucket.count) == (NOW, "ERROR", 4)
    assert await store.delete_project(*ids) == 3
    assert await store.purge_expired(NOW) == 0  # nothing to remove: no mutation
    for query in client.queries:
        assert placeholders(query.sql) <= set(query.parameters)
        assert str(ids[0]) not in query.sql
    for query in client.queries[:4]:
        assert "tenant_id = {tenant_id:UUID} AND project_id = {project_id:UUID}" in query.sql
    (delete,) = client.commands
    assert delete.sql == (
        "ALTER TABLE logs DELETE WHERE tenant_id = {tenant_id:UUID} AND project_id = {project_id:UUID}"
    )
    assert delete.settings == {"mutations_sync": 2}
    with pytest.raises(BadRequest):
        await store.aggregate(make_query(*ids), 60, "message")
    await store.close()


@pytest.mark.parametrize(
    ("error", "read", "write"),
    [
        (DatabaseError("x", code=159), QueryTimeout, StorageUnavailable),
        (DatabaseError("x", code=158), BadRequest, StorageUnavailable),
        (DatabaseError("x", code=307), BadRequest, StorageUnavailable),
        (DatabaseError("x", code=241), StorageUnavailable, StorageUnavailable),
        (DatabaseError("x", code=53), StorageUnavailable, PermanentStorageError),
        (DatabaseError("x", code=117), StorageUnavailable, PermanentStorageError),
        (DataError("x"), StorageUnavailable, PermanentStorageError),
        (DatabaseError("unknown table", code=60), StorageUnavailable, StorageUnavailable),
        (DatabaseError("readonly", code=164), StorageUnavailable, StorageUnavailable),
        (OperationalError("network"), StorageUnavailable, StorageUnavailable),
        (ConnectionError("refused"), StorageUnavailable, StorageUnavailable),
        (ValueError("bad url"), StorageUnavailable, StorageUnavailable),
        (RuntimeError("surprise"), StorageUnavailable, StorageUnavailable),
    ],
)
async def test_errors_are_classified_and_hide_server_text(ids, error, read, write):
    error.args = ("secret-customer-value",)
    client = FakeClient()
    client.error = error
    store = make_store(client)
    for operation, expected in (
        (store.search(make_query(*ids)), read),
        (store.write_batch([make_event(*ids)]), write),
    ):
        with pytest.raises(expected) as caught:
            await operation
        assert type(caught.value) is expected
        assert "secret-customer-value" not in str(caught.value)
        assert caught.value.__cause__ is None and caught.value.__suppress_context__
    await store.close()


async def test_invalid_rows_are_rejected_before_any_network_call(ids):
    client = FakeClient()
    store = make_store(client)
    for change in ({"message": "\ud800"}, {"attributes": {"n": float("inf")}},
                   {"timestamp": NOW.replace(year=1800)}):
        with pytest.raises(PermanentStorageError):
            await store.write_batch([make_event(*ids, **change)])
    assert client.queries == client.inserts == []
    await store.close()


async def test_hung_server_times_out_and_pending_work_is_bounded(ids):
    client = FakeClient()
    client.block = threading.Event()
    store = make_store(client, threads=1, max_pending=2, request_timeout_seconds=0.2)
    first = asyncio.create_task(store.search(make_query(*ids, timeout_seconds=0.1)))
    second = asyncio.create_task(store.write_batch([make_event(*ids)]))
    await asyncio.sleep(0)
    with pytest.raises(StorageUnavailable, match="busy"):
        await store.search(make_query(*ids))
    with pytest.raises(QueryTimeout):
        await first
    with pytest.raises(StorageUnavailable):
        await second
    client.block.set()
    await store.close()
    with pytest.raises(StorageUnavailable):
        await store.ping()


async def test_client_is_created_lazily_with_timeouts(monkeypatch, ids):
    created: list[dict] = []
    client = FakeClient()

    def get_client(**options):
        created.append(options)
        return client

    monkeypatch.setattr(clickhouse_connect, "get_client", get_client)
    settings = Settings(
        _env_file=None, env="test", secret_key="x" * 32, store_backend="clickhouse",
        clickhouse_url="https://user:pw@ch.internal:9999/logs",
    )
    store = create_log_store(settings)
    assert isinstance(store, ClickHouseLogStore) and created == []
    await store.ping()
    await store.ping()
    assert len(created) == 1
    assert created[0]["interface"] == "https"
    assert created[0]["autogenerate_session_id"] is False
    assert created[0]["connect_timeout"] > 0 and created[0]["send_receive_timeout"] > 0
    await store.close()
    assert client.closed
