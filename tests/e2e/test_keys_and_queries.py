"""Blueprint tests 6 and 7: key revocation and rotation, and query abuse."""

from __future__ import annotations

import asyncio
import base64
import json
import uuid
from datetime import timedelta

from logsphere import runtime
from tests.e2e import harness
from tests.e2e.harness import bearer, expect, now, time_range

# -- test 6 -----------------------------------------------------------------------


async def test_revocation_and_rotation(stack):
    a = await stack.tenant("rotate")
    other = await stack.tenant("bystander")
    second_project = await stack.project(a.auth, a.org_id, "second")
    second_key = (await stack.api_key(a.auth, second_project))["key"]
    replacement = await stack.api_key(a.auth, a.project_id, "replacement")

    await stack.accept(a.key, [{"event_id": "old-before", "message": "x"}])
    await stack.accept(replacement["key"], [{"event_id": "new-before", "message": "x"}])

    expect(await stack.control.delete(f"/v1/api-keys/{a.key_id}", headers=a.auth), 204)

    # Immediately, on every kind of request, with nothing queued.
    queued = await stack.lag()
    for _ in range(3):
        response = expect(await stack.ingest(a.key, [{"message": "after"}]), 401)
        assert response.json()["error"]["retryable"] is False
        assert response.headers["www-authenticate"] == "Bearer"
    expect(await stack.ingest(a.key, [{"message": "x"}], idempotency_key="again"), 401)
    assert await stack.lag() == queued

    # Revoking one key leaves every other key alone.
    await stack.accept(replacement["key"], [{"event_id": "new-after", "message": "x"}])
    await stack.accept(second_key, [{"message": "x"}])
    await stack.accept(other.key, [{"message": "x"}])
    expect(await stack.control.delete(f"/v1/api-keys/{a.key_id}", headers=a.auth), 204)
    await stack.accept(replacement["key"], [{"event_id": "new-after-again", "message": "x"}])

    # A revoked key cannot be revived by altering it.
    for variant in (a.key + "x", a.key[:-1], a.key.upper(), a.key.replace("ls_ingest_", "LS_")):
        expect(await stack.ingest(variant, [{"message": "x"}]), 401)

    listing = expect(
        await stack.control.get(f"/v1/projects/{a.project_id}/api-keys", headers=a.auth), 200
    )
    revoked = {k["id"]: k["revoked_at"] for k in listing.json()["data"]}
    assert revoked[a.key_id] is not None and revoked[replacement["id"]] is None
    for secret in (a.key, replacement["key"]):
        assert secret not in listing.text and secret.split("_", 3)[3] not in listing.text

    # What was accepted before the revocation is still delivered.
    await stack.drain()
    assert stack.stored_ids(a.project_id) == [
        "new-after", "new-after-again", "new-before", "old-before",
    ]
    audit = expect(
        await stack.control.get(f"/v1/organizations/{a.org_id}/audit-events", headers=a.auth), 200
    ).json()["data"]
    revocations = [e for e in audit if e["action"] == "api_key.revoked"]
    assert [e["target_id"] for e in revocations] == [a.key_id]


async def test_revocation_under_concurrent_traffic(stack):
    tenant = await stack.tenant("busy", plan="enterprise")
    revoked = asyncio.Event()
    after: list[int] = []
    accepted: list[str] = []

    async def client(number: int) -> None:
        for i in range(30):
            started_after = revoked.is_set()
            event_id = f"c{number}-{i}"
            response = await stack.ingest(tenant.key, [{"event_id": event_id}])
            # 429: the address used up its allowance of failed authentications.
            assert response.status_code in (202, 401, 429), response.text
            if response.status_code == 202:
                accepted.append(event_id)
            if started_after:
                after.append(response.status_code)

    async def revoke() -> None:
        while len(accepted) < 20:
            await asyncio.sleep(0.005)
        url = f"/v1/api-keys/{tenant.key_id}"
        expect(await stack.control.delete(url, headers=tenant.auth), 204)
        revoked.set()

    await asyncio.gather(revoke(), *(client(n) for n in range(5)))
    assert 401 in after
    assert set(after) <= {401, 429}, "a request begun after the revocation was accepted"
    await stack.drain()
    assert stack.stored_ids(tenant.project_id) == sorted(accepted)


async def test_a_client_left_on_the_old_key_does_not_block_the_new_key(stack):
    """Rotation: one instance still holds the revoked key while the others already
    use its replacement, all behind one network address (NAT or a load balancer).
    """
    tenant = await stack.tenant("nat")
    replacement = (await stack.api_key(tenant.auth, tenant.project_id, "new"))["key"]
    neighbour = await stack.tenant("neighbour")
    expect(await stack.control.delete(f"/v1/api-keys/{tenant.key_id}", headers=tenant.auth), 204)
    await stack.accept(replacement, [{"message": "before the stale client retries"}])

    stale = [(await stack.ingest(tenant.key, [{"message": "x"}])).status_code for _ in range(30)]
    assert set(stale) <= {401, 429}

    mine = await stack.ingest(replacement, [{"message": "valid key"}])
    theirs = await stack.ingest(neighbour.key, [{"message": "unrelated tenant"}])
    assert (mine.status_code, theirs.status_code) == (202, 202), (
        f"valid keys were refused: {mine.text} / {theirs.text}"
    )


# -- test 7 -----------------------------------------------------------------------


async def seed(stack, tenant, count: int = 23) -> list[str]:
    """Events sharing a few timestamps, so paging must break ties by event id."""
    base = now() - timedelta(minutes=10)
    events = [
        {
            "event_id": f"e{i:03d}",
            "message": f"row {i}",
            "level": "ERROR" if i % 2 else "INFO",
            "timestamp": (base + timedelta(seconds=i % 3)).isoformat(),
            "number": i,
        }
        for i in range(count)
    ]
    await stack.accept(tenant.key, events)
    await stack.drain()
    return [e["event_id"] for e in events]


async def test_oversized_and_invalid_ranges(stack):
    tenant = await stack.tenant("ranges")
    await seed(stack, tenant, 3)

    async def ask(path: str, window: dict, **extra):
        body = {"project_id": tenant.project_id, "time_range": window, **extra}
        return await stack.query.post(f"/v1/logs/{path}", json=body, headers=tenant.auth)

    routes = (("search", {}), ("fields", {}), ("aggregate", {"interval_seconds": 3600}))
    too_wide = [
        time_range(timedelta(hours=72), timedelta(seconds=5)),
        time_range(timedelta(days=3650)),
        {"from": "0001-01-01T00:00:00Z", "to": "9999-12-31T23:59:59Z"},
    ]
    for path, extra in routes:
        for window in too_wide:
            response = expect(await ask(path, window, **extra), 400)
            assert response.json()["error"]["code"] == "QUERY_RANGE_TOO_LARGE"
        old = {"from": "2001-01-01T00:00:00Z", "to": "2001-01-02T00:00:00Z"}
        response = expect(await ask(path, old, **extra), 400)
        assert response.json()["error"]["code"] == "OUTSIDE_RETENTION"
        current = now().isoformat()
        for window in (
            {"from": current, "to": current},
            time_range(timedelta(hours=-1), timedelta(hours=-1)),
            {"from": "2026-01-01T00:00:00", "to": "2026-01-02T00:00:00"},
            {"from": 0, "to": 1},
            {"from": "yesterday", "to": "now"},
            {"from": "0001-01-01T00:00:00+23:59", "to": current},
            {},
        ):
            expect(await ask(path, window, **extra), 422)
    # Exactly the plan limit is allowed and is cut to the three days of retention.
    response = expect(await ask("search", time_range(timedelta(hours=71), timedelta(hours=1))), 200)
    assert len(response.json()["data"]) == 3
    many = expect(await ask("aggregate", time_range(timedelta(hours=70)), interval_seconds=1), 400)
    assert many.json()["error"]["code"] == "TOO_MANY_BUCKETS"


async def test_unsupported_operators_and_sql_fragments(stack):
    tenant = await stack.tenant("inject")
    victim = await stack.tenant("victim")
    everything = await seed(stack, tenant)
    await stack.accept(victim.key, [{"event_id": "victim-row", "message": "victim data"}])
    await stack.drain()
    base = {"project_id": tenant.project_id, "time_range": time_range()}

    def one(field="level", operator="equals", value="INFO"):
        return {"filters": [{"field": field, "operator": operator, "value": value}]}

    invalid = [
        one(operator="regex"),
        one(operator="like"),
        one(operator="= 1 OR 1=1"),
        one(field="tenant_id"),
        one(field="project_id", value=victim.project_id),
        one(field="raw_event"),
        one(field="level OR 1=1"),
        one(field="attributes.a'); DROP TABLE logs;--"),
        one(field='attributes."x"'),
        one(field="attributes.a..b"),
        one(field="attributes." + "a" * 65),
        one(operator="gt", value=1),
        one(field="attributes.number", operator="gt", value="1 OR 1=1"),
        one(operator="in", value=[]),
        one(operator="in", value=["x"] * 101),
        one(operator="exists", value="x"),
        one(value={"$ne": None}),
        one(value="x" * 1025),
        one(value="a\u0000b"),
        one(field="attributes.number", value=10**30),
        {"filters": [{"field": "level", "operator": "equals", "value": "INFO"}] * 21},
        {"filters": "level = 'INFO'"},
        {"sql": "SELECT * FROM logs"},
        {"where": "1=1"},
        {"tenant_id": victim.org_id},
        {"sort": "timestamp; DROP TABLE logs"},
        {"search_text": "x" * 1025},
        {"limit": 0},
        {"limit": 1001},
        {"limit": -1},
        {"limit": 10**30},
        {"limit": "10"},
        {"offset": 1_000_000},
        {"cursor": "x" * 1025},
    ]
    for extra in invalid:
        response = await stack.query.post("/v1/logs/search", json=base | extra, headers=tenant.auth)
        assert response.status_code == 422, f"{extra!s:.150}: {response.status_code}"
        assert "victim data" not in response.text and "sqlite" not in response.text.lower()
    for group in ("message", "tenant_id", "level, tenant_id", "attributes.number", "1; --"):
        body = base | {"interval_seconds": 3600, "group_by": group}
        expect(await stack.query.post("/v1/logs/aggregate", json=body, headers=tenant.auth), 422)

    fragments = [
        "' OR '1'='1",
        "'; DROP TABLE logs; --",
        "%",
        "_____",
        '" OR 1=1 --',
        f"' UNION SELECT * FROM logs WHERE tenant_id='{victim.org_id}",
        "\\",
        "victim data",
    ]
    for text in fragments:
        for extra in (
            {"search_text": text},
            one(value=text),
            one(field="message", operator="contains", value=text),
            one(field="service", operator="in", value=[text]),
            one(field="attributes.number", value=text),
            one(field="attributes.message", operator="contains", value=text),
        ):
            assert await stack.all_events(tenant, **extra) == [], (text, extra)
    # Not equal to a fragment matches everything of this project, and only that.
    found = await stack.all_events(tenant, **one(operator="not_equals", value="' OR 1=1"))
    assert sorted(e["event_id"] for e in found) == everything
    assert len(stack.stored_ids(victim.project_id)) == 1

    for event_id, status in (("'%20OR%201=1--", 422), ("..%2F..%2Fx", (404, 422)), ("x" * 129, 422)):
        response = await stack.query.get(
            f"/v1/logs/{event_id}", params={"project_id": tenant.project_id}, headers=tenant.auth
        )
        assert response.status_code in (status if isinstance(status, tuple) else (status,))
    body = '{"project_id":"' + tenant.project_id + '",' + "[" * 100_000
    response = await stack.query.post("/v1/logs/search", content=body, headers=tenant.auth)
    assert 400 <= response.status_code < 500, response.status_code


def tamper(cursor: str) -> list[str]:
    payload, mac = cursor.split(".")
    data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))

    def encode(value: dict) -> str:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    flipped = ("A" if mac[0] != "A" else "B") + mac[1:]
    return [
        f"{encode(data | {'e': 'e000'})}.{mac}",
        f"{encode(data | {'t': '2000-01-01T00:00:00+00:00'})}.{mac}",
        f"{payload}.{flipped}",
        f"{payload}.{'A' * 43}",
        f"{payload}.{mac[:-1]}",
        f"{payload[:-2]}.{mac}",
        payload,
        f"{payload}.{mac}.x",
        "' OR 1=1 --",
        ".",
        "eyJ9.eyJ9",
    ]


async def test_pagination_and_cursor_abuse(stack):
    tenant = await stack.tenant("pages", plan="developer")
    thief = await stack.tenant("thief")
    everything = await seed(stack, tenant)
    other_project = await stack.project(tenant.auth, tenant.org_id, "other")
    window = time_range()
    request = {"project_id": tenant.project_id, "time_range": window, "limit": 4}

    async def send(body: dict, token: str = tenant.token):
        return await stack.query.post("/v1/logs/search", json=body, headers=bearer(token))

    for sort in ("timestamp_desc", "timestamp_asc"):
        seen: list[str] = []
        cursor = None
        for _ in range(20):
            extra = {"cursor": cursor} if cursor else {}
            page = expect(await send(request | {"sort": sort} | extra), 200).json()
            assert len(page["data"]) <= 4
            seen += [e["event_id"] for e in page["data"]]
            cursor = page["pagination"]["next_cursor"]
            if cursor is None:
                break
        assert sorted(seen) == everything and len(seen) == len(everything), sort

    cursor = expect(await send(request), 200).json()["pagination"]["next_cursor"]
    expect(await send(request | {"cursor": cursor}), 200)

    def invalid(response):
        expect(response, 400)
        assert response.json()["error"]["code"] == "INVALID_CURSOR", response.text

    for forged in tamper(cursor):
        invalid(await send(request | {"cursor": forged}))
    # Replayed against another query, another project or another organization.
    for change in (
        {"project_id": other_project},
        {"sort": "timestamp_asc"},
        {"search_text": "row"},
        {"filters": [{"field": "level", "operator": "equals", "value": "INFO"}]},
        {"time_range": time_range(timedelta(hours=2))},
    ):
        invalid(await send(request | change | {"cursor": cursor}))
    invalid(await send(request | {"project_id": thief.project_id, "cursor": cursor}, thief.token))
    expect(await send(request | {"cursor": cursor}, thief.token), 404)


class SlowStore:
    """The real store, with searches held until released."""

    def __init__(self, store) -> None:
        self.store = store
        self.gate = asyncio.Event()
        self.entered = 0
        self.slow: set[str] = set()

    def __getattr__(self, name):
        return getattr(self.store, name)

    async def search(self, query):
        if str(query.project_id) in self.slow:
            self.entered += 1
            await self.gate.wait()
        return await self.store.search(query)


async def test_concurrent_query_limit_is_per_organization(tmp_path, monkeypatch):
    real = runtime.create_log_store
    built: list[SlowStore] = []

    def slow_store(settings):
        built.append(SlowStore(real(settings)))
        return built[-1]

    monkeypatch.setattr(runtime, "create_log_store", slow_store)
    async with harness.platform(tmp_path) as stack:
        greedy = await stack.tenant("greedy")
        modest = await stack.tenant("modest")
        store = built[0]
        store.slow.add(greedy.project_id)
        held = [asyncio.create_task(stack.search(greedy)) for _ in range(2)]
        try:
            async with asyncio.timeout(5):
                while store.entered < 2:
                    await asyncio.sleep(0.01)
            for _ in range(5):
                response = expect(await stack.search(greedy), 429)
                assert response.json()["error"]["code"] == "CONCURRENT_QUERY_LIMIT"
                assert response.headers["retry-after"]
            expect(await stack.search(modest), 200)
        finally:
            store.gate.set()
            for response in await asyncio.gather(*held):
                expect(response, 200)
        expect(await stack.search(greedy), 200)
        expect(await stack.search(greedy, project_id=str(uuid.uuid4())), 404)
