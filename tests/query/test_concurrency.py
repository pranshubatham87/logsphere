"""Concurrency limits, timeouts and cancellation. Calls are held open with events."""

import asyncio
import json

import pytest

from logsphere.query.main import QueryLimits, create_app
from tests.query.fakes import Tenant, make_event, search_body, until


def grant(authorizer, tenant):
    authorizer.tokens.add(tenant.token)
    authorizer.grants[(tenant.token, tenant.project_id)] = tenant.access
    return tenant


def post(client, tenant, path="search"):
    body = search_body(tenant)
    if path == "aggregate":
        body["interval_seconds"] = 60
    return client.post(f"/v1/logs/{path}", json=body, headers=tenant.headers)


async def test_per_organization_limit_is_exact_under_a_burst(serve, store, authorizer):
    carol = grant(authorizer, Tenant("carol", max_concurrent_queries=3))
    dave = grant(authorizer, Tenant("dave", max_concurrent_queries=3))
    store.gate = asyncio.Event()
    async with serve() as (client, app):
        runner = app.state.query_runner
        burst = [asyncio.create_task(post(client, carol)) for _ in range(20)]
        # The admitted store calls start one loop turn after they are admitted.
        await until(lambda: sum(t.done() for t in burst) == 17 and store.running >= 3)
        assert store.running == 3 and runner.active_for(carol.tenant_id) == 3
        # Another organization is not affected.
        other = asyncio.create_task(post(client, dave))
        await until(lambda: store.running == 4)
        store.gate.set()
        results = await asyncio.gather(*burst, other)
        assert runner.active == 0 and runner.active_for(carol.tenant_id) == 0
        again = await post(client, carol)
    statuses = [r.status_code for r in results[:20]]
    assert statuses.count(200) == 3 and statuses.count(429) == 17
    rejected = next(r for r in results if r.status_code == 429)
    assert rejected.json()["error"]["code"] == "CONCURRENT_QUERY_LIMIT"
    assert rejected.headers["retry-after"] == "1"
    assert results[20].status_code == again.status_code == 200
    assert store.max_running == 4


async def test_limit_is_shared_by_endpoints_and_projects_of_one_organization(
    serve, store, authorizer
):
    carol = grant(authorizer, Tenant("carol", max_concurrent_queries=1))
    second = Tenant("carol2", max_concurrent_queries=1)
    second.access = second.access.model_copy(update={"tenant_id": carol.tenant_id})
    grant(authorizer, second)
    store.gate = asyncio.Event()
    async with serve() as (client, _):
        held = asyncio.create_task(post(client, carol, "fields"))
        await until(lambda: store.running == 1)
        blocked = [await post(client, second, p) for p in ("search", "fields", "aggregate")]
        blocked.append(
            await client.get(
                "/v1/logs/x",
                params={"project_id": str(second.project_id)},
                headers=second.headers,
            )
        )
        store.gate.set()
        assert (await held).status_code == 200
    assert [r.status_code for r in blocked] == [429] * 4


async def test_global_cap_protects_the_instance(serve, store, alice, bob):
    store.gate = asyncio.Event()
    async with serve(limits=QueryLimits(max_concurrent_queries=2)) as (client, app):
        held = [asyncio.create_task(post(client, alice)) for _ in range(2)]
        await until(lambda: store.running == 2)
        refused = await post(client, bob)
        assert app.state.query_runner.active_for(bob.tenant_id) == 0
        store.gate.set()
        await asyncio.gather(*held)
        accepted = await post(client, bob)
    assert refused.status_code == 503
    assert refused.json()["error"]["code"] == "QUERY_CAPACITY_EXCEEDED"
    assert refused.headers["retry-after"] == "1"
    assert accepted.status_code == 200 and store.max_running == 2


@pytest.mark.parametrize("path", ["search", "fields", "aggregate"])
async def test_timeout_cancels_the_store_call_and_frees_the_slot(serve, store, authorizer, path):
    carol = grant(authorizer, Tenant("carol", max_concurrent_queries=1))
    store.gate = asyncio.Event()
    async with serve(limits=QueryLimits(timeout_seconds=0.05)) as (client, app):
        first = await post(client, carol, path)
        assert app.state.query_runner.active == 0 and store.running == 0
        second = await post(client, carol, path)
        store.gate.set()
        third = await post(client, carol, path)
    assert first.status_code == second.status_code == 504
    assert first.json()["error"] == {
        "code": "QUERY_TIMEOUT",
        "message": "The query took too long. Narrow the time range or add filters.",
        "retryable": True,
    }
    assert third.status_code == 200 and store.cancelled == 2


async def test_single_event_lookup_is_also_timed_out(serve, store, alice):
    store.gate = asyncio.Event()
    async with serve(limits=QueryLimits(timeout_seconds=0.05)) as (client, app):
        r = await client.get(
            "/v1/logs/a1", params={"project_id": str(alice.project_id)}, headers=alice.headers
        )
        assert app.state.query_runner.active == 0
    assert r.status_code == 504


async def test_store_ignoring_cancellation_keeps_its_slot_until_it_finishes(
    serve, store, authorizer, monkeypatch
):
    monkeypatch.setattr("logsphere.query.runner.CANCEL_GRACE_SECONDS", 0.01)
    carol = grant(authorizer, Tenant("carol", max_concurrent_queries=1))
    store.gate = asyncio.Event()
    store.ignore_cancel = True
    async with serve(limits=QueryLimits(timeout_seconds=0.05)) as (client, app):
        runner = app.state.query_runner
        slow = await post(client, carol)
        assert slow.status_code == 504  # answered although the store is still busy
        assert runner.active == 1 and store.running == 1
        assert (await post(client, carol)).status_code == 429
        store.gate.set()
        await until(lambda: runner.active == 0)
        assert (await post(client, carol)).status_code == 200


async def test_cancelled_request_handler_cancels_the_store_and_frees_the_slot(
    serve, store, authorizer
):
    carol = grant(authorizer, Tenant("carol", max_concurrent_queries=1))
    store.gate = asyncio.Event()
    async with serve() as (client, app):
        request = asyncio.create_task(post(client, carol))
        await until(lambda: store.running == 1)
        request.cancel()
        with pytest.raises(asyncio.CancelledError):
            await request
        await until(lambda: app.state.query_runner.active == 0)
        assert store.running == 0 and store.cancelled == 1
        store.gate.set()
        assert (await post(client, carol)).status_code == 200


@pytest.mark.parametrize("method", ["POST", "GET"])
async def test_client_disconnect_cancels_the_store_and_frees_the_slot(
    settings, authorizer, store, alice, method
):
    """Servers do not cancel the handler on disconnect, so drive raw ASGI."""
    app = create_app(settings, authorizer=authorizer, store=store)
    store.gate = asyncio.Event()
    if method == "POST":
        path, query, body = "/v1/logs/search", b"", json.dumps(search_body(alice)).encode()
    else:
        path, query, body = "/v1/logs/a1", f"project_id={alice.project_id}".encode(), b""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": query,
        "headers": [
            (b"authorization", f"Bearer {alice.token}".encode()),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
        ],
        "client": ("127.0.0.1", 1),
        "server": ("test", 80),
    }
    incoming: asyncio.Queue = asyncio.Queue()
    incoming.put_nowait({"type": "http.request", "body": body, "more_body": False})
    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    call = asyncio.create_task(app(scope, incoming.get, send))
    await until(lambda: store.running == 1)
    assert app.state.query_runner.active == 1
    incoming.put_nowait({"type": "http.disconnect"})
    await asyncio.wait_for(call, 5)
    assert store.cancelled == 1 and store.running == 0
    assert app.state.query_runner.active == 0
    assert sent[0]["status"] == 499


async def test_errors_never_leak_slots_under_load(serve, store, authorizer):
    carol = grant(authorizer, Tenant("carol", max_concurrent_queries=4))
    store.events.append(make_event(carol, "c1"))
    async with serve() as (client, app):
        for error in (RuntimeError("x"), None, TimeoutError(), None):
            store.error = error
            await asyncio.gather(*(post(client, carol) for _ in range(12)))
        store.error = None
        assert app.state.query_runner.active == 0
        assert app.state.query_runner.active_for(carol.tenant_id) == 0
        assert (await post(client, carol)).status_code == 200


async def test_hanging_authorizer_times_out(serve, store, authorizer, alice):
    authorizer.delay = asyncio.Event()
    async with serve(limits=QueryLimits(authorize_timeout_seconds=0.05)) as (client, _):
        r = await post(client, alice)
    assert r.status_code == 503 and not store.calls


@pytest.mark.parametrize(
    "bad", [{"timeout_seconds": 0}, {"timeout_seconds": 61}, {"max_concurrent_queries": 0}]
)
def test_limits_are_validated(bad):
    with pytest.raises(ValueError):
        QueryLimits(**bad)
