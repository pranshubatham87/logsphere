"""Behaviour every LogStore must share. ClickHouse runs only with a real server."""

import asyncio
import os
from datetime import timedelta
from uuid import uuid4

import pytest

from logsphere.contracts.errors import BadRequest
from logsphere.contracts.models import Severity
from logsphere.contracts.ports import LogStore
from logsphere.contracts.query import Cursor, SortOrder
from logsphere.storage.clickhouse import ClickHouseLogStore
from logsphere.storage.sqlite import SqliteLogStore
from tests.storage.factories import NOW, make_event, make_query

CLICKHOUSE_URL = os.environ.get("LOGSPHERE_TEST_CLICKHOUSE_URL", "")


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param(
            "clickhouse",
            marks=[
                pytest.mark.integration,
                pytest.mark.skipif(not CLICKHOUSE_URL, reason="LOGSPHERE_TEST_CLICKHOUSE_URL not set"),
            ],
        ),
    ]
)
async def store(request, tmp_path):
    if request.param == "sqlite":
        instance = SqliteLogStore(tmp_path / "logs.db", clock=lambda: NOW, delete_batch_size=3)
        yield instance
        await instance.close()
        return
    table = f"logs_test_{uuid4().hex}"
    instance = ClickHouseLogStore(CLICKHOUSE_URL, table=table, clock=lambda: NOW)
    try:
        await instance.create_schema()
        yield instance
    finally:
        instance._ready_client().command(f"DROP TABLE IF EXISTS {table}")
        await instance.close()


@pytest.fixture
def ids():
    return uuid4(), uuid4()


async def found(store, query) -> set[str]:
    return {event.event_id for event in (await store.search(query)).events}


async def test_implements_the_port(store):
    assert isinstance(store, LogStore)
    await store.ping()


async def test_roundtrip_preserves_every_field(store, ids):
    event = make_event(
        *ids,
        "e1",
        timestamp=NOW - timedelta(microseconds=1234567),
        level=Severity.UNKNOWN,
        level_original="chatty",
        message="line1\nline2\t\"quoted\" 'single' \\ ünïcode 漢字",
        trace_id="t",
        span_id="s",
        request_id="r",
        attributes={"n": 1, "f": 1.5, "b": True, "z": None, "o": {"a-b": [1, {"c": "d"}]}},
        raw_event='{"x":1}',
    )
    assert await store.write_batch([event]) == 1
    assert await store.get_event(*ids, "e1") == event
    assert (await store.search(make_query(*ids))).events == (event,)
    assert await store.get_event(*ids, "missing") is None
    assert await store.write_batch([]) == 0


async def test_writes_are_idempotent_and_first_write_wins(store, ids):
    first = make_event(*ids, "a", message="first")
    assert await store.write_batch([first, first, make_event(*ids, "b")]) == 2
    assert await store.write_batch([first]) == 0
    # Same identity with other content, including another timestamp, adds no row.
    changed = make_event(*ids, "a", message="second", timestamp=NOW - timedelta(hours=3))
    assert await store.write_batch([changed]) == 0
    page = await store.search(make_query(*ids))
    assert sorted(event.event_id for event in page.events) == ["a", "b"]
    assert (await store.get_event(*ids, "a")).message == "first"
    buckets = await store.aggregate(make_query(*ids), 86_400, None)
    assert sum(bucket.count for bucket in buckets) == 2


async def test_concurrent_redelivery_creates_no_duplicates(store, ids):
    batch = [make_event(*ids, f"e{i}", timestamp=NOW - timedelta(seconds=i)) for i in range(50)]
    counts = await asyncio.gather(*(store.write_batch(batch) for _ in range(8)))
    page = await store.search(make_query(*ids))
    assert len(page.events) == len({e.event_id for e in page.events}) == 50
    if isinstance(store, SqliteLogStore):  # ClickHouse counts are check-then-insert
        assert sum(counts) == 50


async def test_tenant_and_project_isolation(store):
    tenant_a, tenant_b, project, other_project = uuid4(), uuid4(), uuid4(), uuid4()
    # The same project id and event id under two tenants are different events.
    await store.write_batch(
        [
            make_event(tenant_a, project, "same", message="of-a", attributes={"only_a": 1}),
            make_event(tenant_b, project, "same", message="of-b", attributes={"only_b": 1}),
            make_event(tenant_a, other_project, "other", message="of-a-other"),
        ]
    )
    for tenant, text in ((tenant_a, "of-a"), (tenant_b, "of-b")):
        page = await store.search(make_query(tenant, project))
        assert [event.message for event in page.events] == [text]
        assert (await store.get_event(tenant, project, "same")).message == text
        buckets = await store.aggregate(make_query(tenant, project), 86_400, None)
        assert sum(bucket.count for bucket in buckets) == 1
    names = {f.name for f in await store.fields(tenant_a, project, NOW - timedelta(1), NOW, 100)}
    assert "attributes.only_a" in names and "attributes.only_b" not in names
    assert await store.get_event(tenant_b, other_project, "other") is None
    assert (await store.search(make_query(tenant_b, other_project))).events == ()

    assert await store.delete_project(tenant_b, other_project) == 0
    assert await store.delete_project(tenant_a, project) == 1
    assert await store.get_event(tenant_a, project, "same") is None
    assert await store.get_event(tenant_b, project, "same") is not None
    assert await store.get_event(tenant_a, other_project, "other") is not None


async def test_expired_rows_are_invisible_before_any_purge(store, ids):
    await store.write_batch(
        [
            make_event(*ids, "live", attributes={"live": 1}),
            make_event(*ids, "gone", expires_at=NOW - timedelta(seconds=1), attributes={"gone": 1}),
            make_event(*ids, "edge", expires_at=NOW, attributes={"edge": 1}),
        ]
    )
    assert await found(store, make_query(*ids)) == {"live"}
    assert await store.get_event(*ids, "gone") is None
    assert await store.get_event(*ids, "edge") is None
    buckets = await store.aggregate(make_query(*ids), 86_400, None)
    assert sum(bucket.count for bucket in buckets) == 1
    fields = {f.name: f.count for f in await store.fields(*ids, NOW - timedelta(1), NOW, 100)}
    assert fields["attributes.live"] == 1 and fields["level"] == 1
    assert "attributes.gone" not in fields and "attributes.edge" not in fields


async def test_purge_and_delete_work_in_batches(store, ids):
    soon = NOW + timedelta(hours=1)
    await store.write_batch(
        [make_event(*ids, f"s{i}", expires_at=soon) for i in range(10)]
        + [make_event(*ids, f"l{i}") for i in range(8)]
    )
    assert await store.purge_expired(NOW) == 0
    assert await store.purge_expired(soon) == 10
    assert await store.purge_expired(soon) == 0
    assert len((await store.search(make_query(*ids))).events) == 8
    assert await store.delete_project(*ids) == 8
    assert (await store.search(make_query(*ids))).events == ()


async def test_time_range_is_start_inclusive_end_exclusive(store, ids):
    start, end = NOW - timedelta(hours=2), NOW - timedelta(hours=1)
    tick = timedelta(microseconds=1)
    moments = {"before": start - tick, "start": start, "last": end - tick, "end": end}
    await store.write_batch([make_event(*ids, k, timestamp=v) for k, v in moments.items()])
    assert await found(store, make_query(*ids, start=start, end=end)) == {"start", "last"}


ATTRIBUTES = {
    "int": {"v": 1},
    "text": {"v": "1"},
    "true": {"v": True},
    "false": {"v": False},
    "float": {"v": 1.0},
    "zero": {"v": 0},
    "big": {"v": 9007199254740993},
    "half": {"v": 2.5},
    "null": {"v": None},
    "object": {"v": {"inner": 1}},
    "array": {"v": [1]},
    "missing": {"other": 1},
    "words": {"v": "Payment FAILED 100% a_b c\\d 'q' \"dq\""},
}
EVERYTHING_WITH_V = set(ATTRIBUTES) - {"missing"}


@pytest.mark.parametrize(
    ("operator", "value", "expected"),
    [
        ("equals", 1, {"int", "float"}),
        ("equals", 1.0, {"int", "float"}),
        ("equals", "1", {"text"}),
        ("equals", True, {"true"}),
        ("equals", False, {"false"}),
        ("equals", 0, {"zero"}),
        ("equals", 9007199254740993, {"big"}),
        ("equals", 9007199254740992, set()),
        ("equals", 10**30, set()),
        ("equals", "true", set()),
        ("equals", "null", set()),
        ("equals", '{"inner":1}', set()),
        ("equals", float("nan"), set()),
        ("not_equals", 1, EVERYTHING_WITH_V - {"int", "float"}),
        ("not_equals", "1", EVERYTHING_WITH_V - {"text"}),
        ("not_equals", True, EVERYTHING_WITH_V - {"true"}),
        ("not_equals", float("nan"), EVERYTHING_WITH_V),
        ("in", ("1", True), {"text", "true"}),
        ("in", (0, 2.5), {"zero", "half"}),
        ("in", (False,), {"false"}),
        ("gt", 1, {"half", "big"}),
        ("gte", 1, {"int", "float", "half", "big"}),
        ("lt", 1, {"zero"}),
        ("lte", 1.0, {"zero", "int", "float"}),
        ("gt", 9007199254740992, {"big"}),
        ("lt", 10**30, {"int", "float", "zero", "half", "big"}),
        ("contains", "payment failed", {"words"}),
        ("contains", "100%", {"words"}),
        ("contains", "a_b", {"words"}),
        ("contains", "c\\d", {"words"}),
        ("contains", "'q' \"DQ\"", {"words"}),
        ("contains", "%", {"words"}),
        ("contains", "_", {"words"}),
        ("contains", "a%b", set()),
        ("contains", "1_0", set()),
        ("contains", "1", {"text", "words"}),
        ("contains", "' OR 1=1 --", set()),
        ("exists", None, EVERYTHING_WITH_V),
    ],
)
async def test_attribute_filter_semantics(store, ids, operator, value, expected):
    await store.write_batch([make_event(*ids, k, attributes=v) for k, v in ATTRIBUTES.items()])
    query = make_query(*ids, ("attributes.v", operator, value))
    assert await found(store, query) == expected


async def test_nested_and_hyphenated_paths(store, ids):
    await store.write_batch(
        [
            make_event(*ids, "deep", attributes={"http-req": {"user-agent": {"x_1": "curl"}}}),
            make_event(*ids, "shallow", attributes={"http-req": "curl"}),
            make_event(*ids, "listed", attributes={"http-req": [{"user-agent": {"x_1": "curl"}}]}),
            make_event(*ids, "digits", attributes={"0": {"1": "curl"}}),
        ]
    )
    path = "attributes.http-req.user-agent.x_1"
    assert await found(store, make_query(*ids, (path, "equals", "curl"))) == {"deep"}
    assert await found(store, make_query(*ids, (path, "exists"))) == {"deep"}
    assert await found(store, make_query(*ids, (path, "not_equals", "wget"))) == {"deep"}
    assert await found(store, make_query(*ids, ("attributes.0.1", "equals", "curl"))) == {"digits"}


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        ((("level", "equals", "ERROR"),), {"err"}),
        ((("level", "not_equals", "ERROR"),), {"info", "bare"}),
        ((("level", "in", ("ERROR", "INFO")),), {"err", "info", "bare"}),
        ((("service", "equals", "billing"),), {"err"}),
        ((("service", "equals", "BILLING"),), set()),
        ((("service", "contains", "BILL"),), {"err"}),
        ((("service", "contains", "%"),), set()),
        ((("message", "contains", "ärger"),), {"err"}),
        ((("trace_id", "exists"),), {"err"}),
        ((("trace_id", "equals", "abc"),), {"err"}),
        ((("trace_id", "equals", ""),), {"info", "bare"}),
        ((("environment", "equals", "staging"),), {"bare"}),
        ((("event_id", "in", ("err", "info")),), {"err", "info"}),
        ((("span_id", "exists"),), set()),
        ((("request_id", "contains", "req"),), {"err"}),
        ((("level", "equals", "INFO"), ("service", "equals", "payments")), {"info"}),
        ((("service", "equals", "x' OR '1'='1"),), set()),
    ],
)
async def test_top_level_filters(store, ids, filters, expected):
    await store.write_batch(
        [
            make_event(
                *ids, "err", level=Severity.ERROR, service="billing", message="Großer ÄRGER",
                trace_id="abc", request_id="req-1",
            ),
            make_event(*ids, "info"),
            make_event(*ids, "bare", service="", environment="staging"),
        ]
    )
    assert await found(store, make_query(*ids, *filters)) == expected


async def test_search_text_is_a_literal_message_substring(store, ids):
    await store.write_batch(
        [
            make_event(*ids, "pct", message="Disk 100% full"),
            make_event(*ids, "plain", message="Disk 1000 full", attributes={"note": "100%"}),
        ]
    )
    assert await found(store, make_query(*ids, search_text="DISK 100% ")) == {"pct"}
    assert await found(store, make_query(*ids, search_text="100_")) == set()
    assert await found(store, make_query(*ids, search_text="'; DROP TABLE logs; --")) == set()
    assert await found(store, make_query(*ids)) == {"pct", "plain"}


@pytest.mark.parametrize("sort", [SortOrder.DESC, SortOrder.ASC])
async def test_keyset_pagination_has_no_gaps_or_duplicates(store, ids, sort):
    # Many events share a timestamp, so the event_id tie breaker matters.
    events = [
        make_event(*ids, f"id-{i:03d}-{'Ab'[i % 2]}", timestamp=NOW - timedelta(microseconds=i // 9))
        for i in range(100)
    ]
    await store.write_batch(events)
    expected = [
        e.event_id
        for e in sorted(events, key=lambda e: (e.timestamp, e.event_id), reverse=sort is SortOrder.DESC)
    ]
    seen: list[str] = []
    cursor = None
    for page_number in range(100):
        page = await store.search(make_query(*ids, sort=sort, limit=7, cursor=cursor))
        seen += [event.event_id for event in page.events]
        # A row that sorts before the cursor arrives while paging; it must not disturb it.
        offset = timedelta(seconds=1 if sort is SortOrder.DESC else -1)
        await store.write_batch([make_event(*ids, f"late-{page_number}", timestamp=NOW + offset)])
        if not page.has_more:
            break
        last = page.events[-1]
        cursor = Cursor(timestamp=last.timestamp, event_id=last.event_id)
    assert [item for item in seen if not item.startswith("late-")] == expected
    assert len(seen) == len(set(seen))
    if sort is SortOrder.DESC:
        assert seen == expected


async def test_has_more_is_exact_at_the_page_boundary(store, ids):
    await store.write_batch([make_event(*ids) for _ in range(5)])
    assert (await store.search(make_query(*ids, limit=5))).has_more is False
    assert (await store.search(make_query(*ids, limit=4))).has_more is True


async def test_fields_report_queryable_names_types_and_counts(store, ids):
    await store.write_batch(
        [
            make_event(*ids, "1", attributes={"n": 1, "o": {"k-1": "x"}, "a.b": 1, "sp ace": 1}),
            make_event(*ids, "2", attributes={"n": "one", "list": [1], "empty": {}, "b": False}),
            make_event(*ids, "old", timestamp=NOW - timedelta(days=3), attributes={"old": 1}),
        ]
    )
    fields = await store.fields(*ids, NOW - timedelta(days=1), NOW, 100)
    by_name = {f.name: (f.types, f.count) for f in fields}
    assert by_name["attributes.n"] == (("number", "string"), 2)
    assert by_name["attributes.o.k-1"] == (("string",), 1)
    assert by_name["attributes.list"] == (("array",), 1)
    assert by_name["attributes.empty"] == (("object",), 1)
    assert by_name["attributes.b"] == (("boolean",), 1)
    assert by_name["service"] == (("string",), 2)
    assert "trace_id" not in by_name and "attributes.old" not in by_name
    # Every reported name is usable in a filter and unaddressable keys are absent.
    for name in by_name:
        assert await found(store, make_query(*ids, (name, "exists")))
    assert not any("a.b" in name or "sp ace" in name for name in by_name)
    assert len(await store.fields(*ids, NOW - timedelta(days=1), NOW, 3)) == 3
    assert await store.fields(*ids, NOW - timedelta(days=1), NOW, 0) == []


async def test_aggregate_buckets_are_epoch_aligned_ordered_and_filtered(store, ids):
    hour = NOW.replace(minute=0, second=0) - timedelta(hours=3)
    await store.write_batch(
        [
            make_event(*ids, "a", timestamp=hour + timedelta(minutes=1), level=Severity.ERROR),
            make_event(*ids, "b", timestamp=hour + timedelta(minutes=59), level=Severity.INFO),
            make_event(*ids, "c", timestamp=hour + timedelta(minutes=59), level=Severity.ERROR),
            make_event(*ids, "d", timestamp=hour + timedelta(hours=2), service=""),
        ]
    )
    plain = await store.aggregate(make_query(*ids, limit=1), 3600, None)
    assert [(b.bucket_start, b.group, b.count) for b in plain] == [
        (hour, None, 3),
        (hour + timedelta(hours=2), None, 1),
    ]
    grouped = await store.aggregate(make_query(*ids), 3600, "level")
    assert [(b.bucket_start, b.group, b.count) for b in grouped] == [
        (hour, "ERROR", 2),
        (hour, "INFO", 1),
        (hour + timedelta(hours=2), "INFO", 1),
    ]
    services = await store.aggregate(make_query(*ids), 86_400, "service")
    assert {b.group for b in services} == {"", "payments"}
    filtered = await store.aggregate(make_query(*ids, ("level", "equals", "ERROR")), 3600, None)
    assert [b.count for b in filtered] == [2]


async def test_aggregate_is_bounded_and_validates_arguments(store, ids):
    with pytest.raises(BadRequest):
        await store.aggregate(make_query(*ids), 1, None)  # 172800 buckets
    for interval, group in ((0, None), (-5, None), (60, "message"), (60, "level; DROP TABLE logs")):
        with pytest.raises(BadRequest):
            await store.aggregate(make_query(*ids), interval, group)
    # Few time buckets but more groups than the bound.
    await store.write_batch([make_event(*ids, f"e{i}", service=f"s{i}") for i in range(2001)])
    with pytest.raises(BadRequest):
        await store.aggregate(make_query(*ids), 86_400, "service")
