from datetime import timedelta
from uuid import uuid4

import pytest

from logsphere.contracts.errors import StorageUnavailable, Unavailable
from logsphere.contracts.models import Severity
from logsphere.contracts.query import AggregateBucket, FieldInfo, SearchPage, SortOrder
from tests.query.fakes import Tenant, make_event, now, search_body, time_range

CANARY = "canary-internal-detail"


def code(response) -> str:
    return response.json()["error"]["code"]


async def test_search_returns_own_rows_without_raw_event(serve, store, alice, bob):
    store.events += [make_event(alice, "a1"), make_event(bob, "b1")]
    async with serve() as (client, _):
        r = await client.post("/v1/logs/search", json=search_body(alice), headers=alice.headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert [e["event_id"] for e in body["data"]] == ["a1"]
    assert "raw_event" not in body["data"][0] and "RAW-" not in r.text
    assert "tenant_id" not in body["data"][0]
    assert body["data"][0]["level"] == "ERROR"
    assert body["data"][0]["attributes"] == {"order_id": "a1"}
    assert body["pagination"] == {"next_cursor": None, "has_more": False}
    assert body["query"]["duration_ms"] >= 0
    assert body["query"]["time_range"]["from"] < body["query"]["time_range"]["to"]
    query = store.queries[0]
    assert (query.tenant_id, query.project_id) == (alice.tenant_id, alice.project_id)
    assert query.timeout_seconds == 10.0 and query.limit == 100


async def test_structured_query_reaches_the_store_with_types_kept(serve, store, alice):
    body = search_body(
        alice,
        filters=[
            {"field": "level", "operator": "equals", "value": "ERROR"},
            {"field": "attributes.n", "operator": "in", "value": [1, "1", True, 1.5]},
        ],
        search_text="payment failed",
        sort="timestamp_asc",
        limit=7,
    )
    async with serve() as (client, _):
        r = await client.post("/v1/logs/search", json=body, headers=alice.headers)
    assert r.status_code == 200, r.text
    query = store.queries[0]
    assert [type(v) for v in query.filters[1].value] == [int, str, bool, float]
    assert (query.search_text, query.sort, query.limit) == ("payment failed", SortOrder.ASC, 7)


# --- tenant isolation -------------------------------------------------------


@pytest.mark.parametrize("path", ["search", "fields", "aggregate", "event"])
async def test_other_tenants_project_is_not_found_and_store_is_untouched(
    serve, store, alice, bob, path
):
    store.events.append(make_event(bob, "b1"))
    async with serve() as (client, _):
        if path == "event":
            r = await client.get(
                "/v1/logs/b1", params={"project_id": str(bob.project_id)}, headers=alice.headers
            )
        else:
            body = search_body(bob)
            if path == "aggregate":
                body["interval_seconds"] = 60
            r = await client.post(f"/v1/logs/{path}", json=body, headers=alice.headers)
    assert r.status_code == 404 and code(r) == "NOT_FOUND"
    assert "bob" not in r.text
    assert not store.calls


async def test_event_of_another_tenant_cannot_be_read_through_own_project(
    serve, store, alice, bob
):
    store.events.append(make_event(bob, "shared-id"))
    async with serve() as (client, _):
        stolen = await client.get(
            "/v1/logs/shared-id",
            params={"project_id": str(alice.project_id)},
            headers=alice.headers,
        )
        unknown = await client.get(
            "/v1/logs/nope", params={"project_id": str(alice.project_id)}, headers=alice.headers
        )
    assert stolen.status_code == unknown.status_code == 404
    assert stolen.json()["error"] == unknown.json()["error"]
    assert store.arguments[0] == (alice.tenant_id, alice.project_id, "shared-id")


@pytest.mark.parametrize(
    "extra",
    [
        {"tenant_id": str(uuid4())},
        {"raw_sql": "SELECT 1"},
        {"offset": 10},
        {"timeout_seconds": 60},
        {"time_range": {"from": "2026-01-01T00:00:00Z", "to": "2026-01-02T00:00:00Z", "tz": "x"}},
        {"time_range": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}},
        {"filters": [{"field": "level", "operator": "equals", "value": "x", "or": []}]},
        {"filters": [{"field": "tenant_id", "operator": "equals", "value": "x"}]},
    ],
)
async def test_unknown_or_forbidden_body_fields_are_rejected(serve, store, alice, extra):
    async with serve() as (client, _):
        r = await client.post(
            "/v1/logs/search", json=search_body(alice, **extra), headers=alice.headers
        )
    assert r.status_code == 422, r.text
    assert not store.calls


@pytest.mark.parametrize(
    "change",
    [
        {"limit": 0},
        {"limit": 1001},
        {"limit": "10"},
        {"limit": True},
        {"sort": "message"},
        {"search_text": "x" * 1025},
        {"search_text": "a\x00b"},
        {"cursor": "x" * 1025},
        {"filters": [{"field": "level", "operator": "exists"}] * 21},
        {"filters": [{"field": "attributes.n", "operator": "equals", "value": 2**64}]},
        {"time_range": {"from": "2026-01-01T00:00:00", "to": "2026-01-02T00:00:00"}},
        {"time_range": {"from": "2026-01-02T00:00:00Z", "to": "2026-01-01T00:00:00Z"}},
        {"time_range": {"from": 1, "to": 2}},
        {"time_range": {"from": "0001-01-01T00:00:00+05:00", "to": "2026-01-02T00:00:00Z"}},
        {"project_id": "not-a-uuid"},
    ],
)
async def test_invalid_values_are_client_errors(serve, store, alice, change):
    async with serve() as (client, _):
        r = await client.post(
            "/v1/logs/search", json=search_body(alice) | change, headers=alice.headers
        )
    assert r.status_code == 422, r.text
    assert not store.calls


@pytest.mark.parametrize(
    "raw_value", [b'"\\ud800"', b"NaN", b"1e400", b'["\\udfff"]']
)
async def test_unencodable_filter_values_are_rejected_not_500(serve, store, alice, raw_value):
    operator = b"in" if raw_value.startswith(b"[") else b"equals"
    window = time_range()
    content = (
        b'{"project_id":"%s","time_range":{"from":"%s","to":"%s"},'
        b'"filters":[{"field":"attributes.a","operator":"%s","value":%s}]}'
    ) % (
        str(alice.project_id).encode(),
        window["from"].encode(),
        window["to"].encode(),
        operator,
        raw_value,
    )
    async with serve() as (client, _):
        r = await client.post(
            "/v1/logs/search",
            content=content,
            headers=alice.headers | {"Content-Type": "application/json"},
        )
    assert r.status_code == 422, r.text
    assert not store.calls


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Basic abc"},
        {"Authorization": "Bearer wrong"},
        {"Authorization": "Bearer ls_ingest_abc_def"},
    ],
)
async def test_bad_credentials_are_401(serve, store, alice, headers):
    async with serve() as (client, _):
        r = await client.post("/v1/logs/search", json=search_body(alice), headers=headers)
    assert r.status_code == 401 and not store.calls


async def test_ingestion_key_is_refused_even_if_an_authorizer_would_accept_it(
    serve, store, authorizer, alice
):
    token = "ls_ingest_abc_def"
    authorizer.tokens.add(token)
    authorizer.grants[(token, alice.project_id)] = alice.access
    async with serve() as (client, _):
        r = await client.post(
            "/v1/logs/search",
            json=search_body(alice),
            headers={"Authorization": f"Bearer {token}"},
        )
    assert r.status_code == 401 and not authorizer.calls and not store.calls


async def test_authorizer_answering_for_another_project_is_not_trusted(
    serve, store, authorizer, alice, bob
):
    authorizer.grants[(alice.token, alice.project_id)] = bob.access
    store.events.append(make_event(bob, "b1"))
    async with serve() as (client, _):
        r = await client.post("/v1/logs/search", json=search_body(alice), headers=alice.headers)
    assert r.status_code == 500 and not store.calls


@pytest.mark.parametrize(
    "error,status",
    [(Unavailable(f"db {CANARY}"), 503), (RuntimeError(CANARY), 500), (TimeoutError(), 503)],
)
async def test_authorizer_failures_hide_internals(serve, store, authorizer, alice, error, status):
    authorizer.error = error
    async with serve() as (client, _):
        r = await client.post("/v1/logs/search", json=search_body(alice), headers=alice.headers)
    assert r.status_code == status and CANARY not in r.text and not store.calls


@pytest.mark.parametrize("path", ["search", "event"])
async def test_store_returning_a_foreign_row_leaks_nothing(serve, store, alice, bob, path):
    foreign = make_event(bob, "b1")

    async def leaking_search(query):
        return SearchPage(events=(foreign,), has_more=False)

    async def leaking_get(*args):
        return foreign

    store.search, store.get_event = leaking_search, leaking_get
    async with serve() as (client, _):
        if path == "search":
            r = await client.post(
                "/v1/logs/search", json=search_body(alice), headers=alice.headers
            )
        else:
            r = await client.get(
                "/v1/logs/b1", params={"project_id": str(alice.project_id)}, headers=alice.headers
            )
    assert r.status_code == 500 and "bob" not in r.text


@pytest.mark.parametrize(
    "error,status,error_code",
    [
        (StorageUnavailable(f"clickhouse at {CANARY}"), 503, "STORAGE_UNAVAILABLE"),
        (TimeoutError(CANARY), 504, "QUERY_TIMEOUT"),
        (RuntimeError(f"SELECT {CANARY}"), 500, "INTERNAL_ERROR"),
        (ValueError(CANARY), 500, "INTERNAL_ERROR"),
    ],
)
async def test_store_errors_never_reach_the_client(serve, store, alice, error, status, error_code):
    store.error = error
    async with serve() as (client, app):
        r = await client.post("/v1/logs/search", json=search_body(alice), headers=alice.headers)
        assert app.state.query_runner.active == 0
    assert r.status_code == status and code(r) == error_code
    assert CANARY not in r.text


# --- plan limits ------------------------------------------------------------


async def test_range_longer_than_the_plan_is_rejected(serve, store, authorizer):
    carol = Tenant("carol", max_query_range_hours=24, retention_days=30)
    authorizer.tokens.add(carol.token)
    authorizer.grants[(carol.token, carol.project_id)] = carol.access
    async with serve() as (client, _):
        over = await client.post(
            "/v1/logs/search",
            json=search_body(carol) | {"time_range": time_range(24.01)},
            headers=carol.headers,
        )
        within = await client.post(
            "/v1/logs/search",
            json=search_body(carol) | {"time_range": time_range(24)},
            headers=carol.headers,
        )
    assert over.status_code == 400 and code(over) == "QUERY_RANGE_TOO_LARGE"
    assert within.status_code == 200 and store.calls["search"] == 1


async def test_start_is_cut_at_retention_and_reported(serve, store, alice):
    store.events += [
        make_event(alice, "new", age=timedelta(days=6)),
        make_event(alice, "old", age=timedelta(days=8)),
    ]
    body = search_body(alice) | {"time_range": time_range(24 * 20)}
    before = now()
    async with serve() as (client, _):
        r = await client.post("/v1/logs/search", json=body, headers=alice.headers)
    start = store.queries[0].start
    assert before - timedelta(days=7) <= start <= now() - timedelta(days=7)
    assert r.json()["query"]["time_range"]["from"] == start.isoformat()
    assert [e["event_id"] for e in r.json()["data"]] == ["new"]


@pytest.mark.parametrize("path", ["search", "fields", "aggregate"])
async def test_range_entirely_before_retention_is_rejected(serve, store, alice, path):
    end = now() - timedelta(days=8)
    body = search_body(alice) | {
        "time_range": {"from": (end - timedelta(days=1)).isoformat(), "to": end.isoformat()}
    }
    if path == "aggregate":
        body["interval_seconds"] = 3600
    async with serve() as (client, _):
        r = await client.post(f"/v1/logs/{path}", json=body, headers=alice.headers)
    assert r.status_code == 400 and code(r) == "OUTSIDE_RETENTION" and not store.calls


@pytest.mark.parametrize(
    "extra",
    [
        {"expires_at": now() - timedelta(seconds=1)},
        {"timestamp": now() - timedelta(days=8)},
    ],
)
async def test_single_event_past_expiry_or_retention_is_not_found(serve, store, alice, extra):
    store.events.append(make_event(alice, "a1", **extra))
    async with serve() as (client, _):
        r = await client.get(
            "/v1/logs/a1", params={"project_id": str(alice.project_id)}, headers=alice.headers
        )
    assert r.status_code == 404 and "RAW-" not in r.text


async def test_single_event_includes_raw_event(serve, store, alice):
    store.events.append(make_event(alice, "a.b:c-1"))
    async with serve() as (client, _):
        r = await client.get(
            "/v1/logs/a.b:c-1",
            params={"project_id": str(alice.project_id)},
            headers=alice.headers,
        )
        bad_id = await client.get(
            "/v1/logs/bad%20id",
            params={"project_id": str(alice.project_id)},
            headers=alice.headers,
        )
        no_project = await client.get("/v1/logs/a1", headers=alice.headers)
    assert r.status_code == 200, r.text
    assert r.json()["data"]["raw_event"] == "RAW-alice-a.b:c-1"
    assert r.json()["query"]["duration_ms"] >= 0
    assert bad_id.status_code == no_project.status_code == 422
    assert store.calls["get_event"] == 1


async def test_stored_values_that_json_cannot_hold_do_not_break_the_page(serve, store, alice):
    store.events.append(
        make_event(
            alice,
            "a1",
            message="bad \ud800 text",
            attributes={"nan": float("nan"), "list": [float("inf"), "\udfff"]},
        )
    )
    async with serve() as (client, _):
        r = await client.post("/v1/logs/search", json=search_body(alice), headers=alice.headers)
    assert r.status_code == 200, r.text
    assert r.json()["data"][0]["attributes"] == {"nan": None, "list": [None, "?"]}
    assert r.json()["data"][0]["level"] == Severity.ERROR.value


# --- fields and aggregate ---------------------------------------------------


async def test_fields_are_scoped_and_bounded(serve, store, alice):
    store.field_info = [FieldInfo(name=f"attributes.f{i}", types=("string",), count=i) for i in range(9)]
    async with serve() as (client, _):
        r = await client.post(
            "/v1/logs/fields", json=search_body(alice) | {"limit": 3}, headers=alice.headers
        )
        too_big = await client.post(
            "/v1/logs/fields", json=search_body(alice) | {"limit": 1001}, headers=alice.headers
        )
        extra = await client.post(
            "/v1/logs/fields", json=search_body(alice) | {"filters": []}, headers=alice.headers
        )
    assert r.status_code == 200, r.text
    assert [f["name"] for f in r.json()["data"]] == [f"attributes.f{i}" for i in range(3)]
    assert r.json()["query"]["time_range"]["to"]
    assert store.arguments[0][:2] == (alice.tenant_id, alice.project_id)
    assert store.arguments[0][4] == 3
    assert too_big.status_code == extra.status_code == 422


async def test_aggregate_passes_authorized_query(serve, store, alice):
    store.buckets = [AggregateBucket(bucket_start=now(), group="payments", count=4)]
    body = search_body(alice, interval_seconds=60, group_by="service", search_text="x")
    async with serve() as (client, _):
        r = await client.post("/v1/logs/aggregate", json=body, headers=alice.headers)
    assert r.status_code == 200, r.text
    assert r.json()["data"][0]["count"] == 4 and r.json()["interval_seconds"] == 60
    assert store.queries[0].tenant_id == alice.tenant_id
    assert store.queries[0].search_text == "x"
    assert store.arguments[0] == (60, "service")


@pytest.mark.parametrize(
    "extra",
    [
        {},
        {"interval_seconds": 0},
        {"interval_seconds": 60, "group_by": "message"},
        {"interval_seconds": 60, "group_by": "attributes.user"},
        {"interval_seconds": 60, "limit": 5},
    ],
)
async def test_aggregate_rejects_bad_parameters(serve, store, alice, extra):
    async with serve() as (client, _):
        r = await client.post(
            "/v1/logs/aggregate", json=search_body(alice) | extra, headers=alice.headers
        )
    assert r.status_code == 422 and not store.calls


@pytest.mark.parametrize(
    "offset_seconds,seconds,allowed",
    [
        (0, 2000, True),  # aligned: exactly 2000 one second buckets
        (0, 2001, False),
        (0.5, 1999, True),  # unaligned ranges touch one extra bucket
        (0.5, 2000, False),
    ],
)
async def test_aggregate_bucket_limit_counts_aligned_buckets(
    serve, store, alice, offset_seconds, seconds, allowed
):
    base = (now() - timedelta(hours=2)).replace(microsecond=0)
    start = base + timedelta(seconds=offset_seconds)
    body = search_body(alice, interval_seconds=1) | {
        "time_range": {
            "from": start.isoformat(),
            "to": (start + timedelta(seconds=seconds)).isoformat(),
        }
    }
    async with serve() as (client, _):
        r = await client.post("/v1/logs/aggregate", json=body, headers=alice.headers)
    if allowed:
        assert r.status_code == 200, r.text
    else:
        assert r.status_code == 400 and code(r) == "TOO_MANY_BUCKETS" and not store.calls


async def test_aggregate_result_rows_are_bounded(serve, store, alice):
    from logsphere.query.main import QueryLimits

    store.buckets = [AggregateBucket(bucket_start=now(), group=str(i), count=1) for i in range(4)]
    async with serve(limits=QueryLimits(max_aggregate_rows=3)) as (client, _):
        r = await client.post(
            "/v1/logs/aggregate",
            json=search_body(alice, interval_seconds=60),
            headers=alice.headers,
        )
    assert r.status_code == 400 and code(r) == "AGGREGATE_RESULT_TOO_LARGE"


async def test_readiness_follows_the_store(serve, store):
    async with serve() as (client, _):
        ready = await client.get("/health/ready")
        store.error = RuntimeError(CANARY)
        down = await client.get("/health/ready")
    assert ready.status_code == 200 and down.status_code == 503 and CANARY not in down.text


async def test_oversized_body_is_413(serve, settings, store, alice):
    async with serve() as (client, _):
        r = await client.post(
            "/v1/logs/search",
            content=b" " * (settings.max_request_bytes + 1),
            headers=alice.headers,
        )
    assert r.status_code == 413 and not store.calls
