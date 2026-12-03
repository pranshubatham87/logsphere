import base64
import json
from datetime import timedelta

import pytest

from logsphere.common.config import Settings
from tests.query.fakes import make_event, search_body


async def page(client, tenant, body):
    return await client.post("/v1/logs/search", json=body, headers=tenant.headers)


def body_with_filters(tenant):
    return search_body(
        tenant,
        filters=[{"field": "attributes.n", "operator": "not_equals", "value": 1}],
        search_text="message",
        limit=2,
    )


@pytest.mark.parametrize("sort", ["timestamp_desc", "timestamp_asc"])
async def test_paging_visits_every_row_once_even_with_equal_timestamps(serve, store, alice, sort):
    same = make_event(alice, "x").timestamp
    store.events += [make_event(alice, f"e{i}", timestamp=same) for i in range(5)]
    store.events += [make_event(alice, "early", age=timedelta(minutes=30))]
    body = search_body(alice, sort=sort, limit=2)
    seen: list[str] = []
    async with serve() as (client, _):
        for _ in range(10):
            r = await page(client, alice, body)
            assert r.status_code == 200, r.text
            seen += [e["event_id"] for e in r.json()["data"]]
            if not r.json()["pagination"]["has_more"]:
                break
            body["cursor"] = r.json()["pagination"]["next_cursor"]
    ascending = ["early", "e0", "e1", "e2", "e3", "e4"]
    assert seen == (ascending if sort == "timestamp_asc" else ascending[::-1])


async def first_cursor(client, tenant, body) -> str:
    r = await page(client, tenant, body)
    assert r.status_code == 200, r.text
    return r.json()["pagination"]["next_cursor"]


@pytest.fixture
def rows(store, alice, bob):
    for tenant in (alice, bob):
        store.events += [
            make_event(tenant, f"{tenant.name}{i}", age=timedelta(minutes=i + 1)) for i in range(5)
        ]


async def test_cursor_survives_page_size_change_and_equivalent_time_zones(serve, store, alice, rows):
    body = search_body(alice, limit=2)
    async with serve() as (client, _):
        cursor = await first_cursor(client, alice, body)
        same_instant = {k: v.replace("+00:00", "Z") for k, v in body["time_range"].items()}
        r = await page(
            client, alice, body | {"limit": 3, "cursor": cursor, "time_range": same_instant}
        )
    assert r.status_code == 200, r.text
    assert [e["event_id"] for e in r.json()["data"]] == ["alice2", "alice3", "alice4"]


def _shift(window: dict, key: str) -> dict:
    from datetime import datetime

    moved = datetime.fromisoformat(window[key]) - timedelta(microseconds=1)
    return window | {key: moved.isoformat()}


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b | {"time_range": _shift(b["time_range"], "from")},
        lambda b: b | {"time_range": _shift(b["time_range"], "to")},
        lambda b: b | {"sort": "timestamp_asc"},
        lambda b: b | {"search_text": "messag"},
        lambda b: b | {"search_text": None},
        lambda b: b | {"filters": []},
        lambda b: b | {"filters": [b["filters"][0] | {"value": "1"}]},
        lambda b: b | {"filters": [b["filters"][0] | {"value": 1.0}]},
        lambda b: b | {"filters": [b["filters"][0] | {"value": True}]},
        lambda b: b | {"filters": [b["filters"][0] | {"operator": "equals"}]},
    ],
)
async def test_cursor_cannot_be_replayed_on_a_different_query(serve, store, alice, rows, change):
    body = body_with_filters(alice)
    async with serve() as (client, _):
        body["cursor"] = await first_cursor(client, alice, body)
        unchanged = await page(client, alice, body)
        calls = store.calls["search"]
        replay = await page(client, alice, change(body))
    assert unchanged.status_code == 200, unchanged.text
    assert replay.status_code == 400, replay.text
    assert replay.json()["error"]["code"] == "INVALID_CURSOR"
    assert store.calls["search"] == calls


async def test_cursor_is_bound_to_tenant_and_project(serve, store, authorizer, alice, bob, rows):
    async with serve() as (client, _):
        cursor = await first_cursor(client, alice, body_with_filters(alice))
        body = body_with_filters(alice) | {"project_id": str(bob.project_id), "cursor": cursor}
        r = await page(client, bob, body)
        # Even a user with access to both projects cannot move a cursor across.
        authorizer.grants[(alice.token, bob.project_id)] = bob.access
        r2 = await page(client, alice, body)
    assert r.status_code == r2.status_code == 400


async def test_tampered_forged_or_foreign_key_cursors_are_rejected(serve, store, alice, rows):
    body = search_body(alice, limit=2)
    other_key = Settings(_env_file=None, env="test", secret_key="z" * 32)
    async with serve() as (client, _):
        cursor = await first_cursor(client, alice, body)
    async with serve(settings=other_key) as (client, _):
        foreign = await page(client, alice, body | {"cursor": cursor})
    assert foreign.status_code == 400

    payload, mac = cursor.split(".")
    decoded = json.loads(base64.urlsafe_b64decode(payload + "=="))
    decoded["e"] = "alice9"
    forged = base64.urlsafe_b64encode(json.dumps(decoded).encode()).decode().rstrip("=")
    flipped = mac[:-2] + ("A" if mac[-2] != "A" else "B") + mac[-1]
    bad = [
        f"{forged}.{mac}",
        f"{payload}.{flipped}",
        f"{payload}.{mac[:-1]}",
        f"{payload}=.{mac}",
        f"{payload}.{mac}.{mac}",
        payload,
        "",
        "...",
        "é.é",
        f"A.{mac}",
    ]
    async with serve() as (client, _):
        calls = store.calls["search"]
        for token in bad:
            r = await page(client, alice, body | {"cursor": token})
            assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_CURSOR", token
    assert store.calls["search"] == calls
