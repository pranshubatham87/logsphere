import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI

from logsphere.common.http import install_common
from logsphere.contracts.errors import NotFound, Unauthorized, Unavailable
from logsphere.contracts.models import AccessContext, Role
from logsphere.usage.api import MAX_DAYS, MAX_HOURS, create_router
from logsphere.usage.recorder import SqlUsageRecorder
from tests.usage.helpers import T0, open_database, seed_project

NOW = datetime(2026, 11, 30, 12, 30, tzinfo=UTC)


class FakeAuthorizer:
    """Token -> (user, role per project). Unknown project or non member: NotFound."""

    def __init__(self) -> None:
        self.grants: dict[tuple[str, object], AccessContext] = {}
        self.tokens: set[str] = set()
        self.error: BaseException | None = None
        self.hang = False
        self.override: AccessContext | None = None
        self.calls = 0

    def grant(self, token, tenant, project, role, **plan) -> None:
        self.tokens.add(token)
        self.grants[(token, project)] = AccessContext(
            user_id=uuid4(), tenant_id=tenant, project_id=project, role=role, **plan
        )

    async def authorize(self, token, project_id):
        self.calls += 1
        if self.hang:
            await asyncio.sleep(60)
        if self.error:
            raise self.error
        if token not in self.tokens:
            raise Unauthorized("Invalid access token")
        if self.override is not None:
            return self.override
        access = self.grants.get((token, project_id))
        if access is None:
            raise NotFound("Project not found")
        return access


@pytest.fixture
async def db(tmp_path):
    database = await open_database(tmp_path / "meta.db")
    yield database
    await database.close()


@pytest.fixture
async def world(db):
    tenant, project = await seed_project(db)
    other_tenant, other_project = await seed_project(db)
    authorizer = FakeAuthorizer()
    for role in Role:
        authorizer.grant(f"tok-{role.value}", tenant, project, role)
    authorizer.grant("tok-outsider", other_tenant, other_project, Role.OWNER)
    recorder = SqlUsageRecorder(db)

    async def add(project_id, batch, at, events, size):
        await recorder.record_batch(
            tenant_id=tenant, project_id=project_id, batch_id=batch, events=events,
            byte_count=size, at=at,
        )

    class World:
        pass

    w = World()
    w.tenant, w.project, w.other_project = tenant, project, other_project
    w.authorizer, w.add = authorizer, add
    return w


def build(db, authorizer, **options):
    app = FastAPI()
    install_common(app, service="usage-test", max_body_bytes=1000)
    app.include_router(create_router(authorizer, db, clock=lambda: NOW, **options))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


@pytest.fixture
async def client(db, world):
    async with build(db, world.authorizer) as c:
        yield c


def auth(token):
    return {"Authorization": f"Bearer {token}"}


async def get(client, project, token="tok-viewer", **params):
    return await client.get(f"/v1/projects/{project}/usage", params=params, headers=auth(token))


@pytest.mark.parametrize("role", [r.value for r in Role])
async def test_every_member_role_can_read_usage(client, world, role):
    await world.add(world.project, "a", T0, 2, 20)
    response = await get(client, world.project, f"tok-{role}", interval="hour",
                         **{"from": T0.isoformat(), "to": (T0 + timedelta(hours=1)).isoformat()})
    assert response.status_code == 200
    assert response.json()["totals"] == {"events": 2, "bytes": 20}


async def test_outsider_and_unknown_project_are_indistinguishable(client, world):
    outsider = await get(client, world.project, "tok-outsider")
    unknown = await get(client, uuid4(), "tok-viewer")
    assert outsider.status_code == unknown.status_code == 404
    strip = lambda r: {k: v for k, v in r.json()["error"].items() if k != "request_id"}  # noqa: E731
    assert strip(outsider) == strip(unknown)
    assert str(world.project) not in outsider.text


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({}, 401),
        ({"Authorization": "Basic abc"}, 401),
        ({"Authorization": "Bearer "}, 401),
        ({"Authorization": "Bearer nope"}, 401),
        ({"Authorization": "Bearer ls_ingest_abcd_secretsecret"}, 401),
    ],
)
async def test_bad_credentials_are_401(client, world, headers, status):
    response = await client.get(f"/v1/projects/{world.project}/usage", headers=headers)
    assert response.status_code == status
    assert "secretsecret" not in response.text


async def test_ingestion_key_never_reaches_the_authorizer(client, world):
    before = world.authorizer.calls
    await client.get(
        f"/v1/projects/{world.project}/usage", headers=auth("ls_ingest_abcd_secretsecret")
    )
    assert world.authorizer.calls == before


async def test_other_projects_usage_is_never_included(client, world):
    await world.add(world.project, "mine", T0, 1, 10)
    await world.add(world.other_project, "theirs", T0, 500, 5000)
    body = (await get(client, world.project, interval="hour",
                      **{"from": T0.isoformat(), "to": (T0 + timedelta(hours=1)).isoformat()})).json()
    assert body["totals"] == {"events": 1, "bytes": 10}


async def test_hour_interval_zero_fills_gaps_and_is_ordered(client, world):
    await world.add(world.project, "a", T0, 1, 10)
    await world.add(world.project, "b", T0 + timedelta(hours=3), 2, 20)
    body = (await get(client, world.project, interval="hour",
                      **{"from": T0.isoformat(), "to": (T0 + timedelta(hours=5)).isoformat()})).json()
    assert [(d["period_start"], d["events"], d["bytes"]) for d in body["data"]] == [
        ("2026-11-30T12:00:00Z", 1, 10),
        ("2026-11-30T13:00:00Z", 0, 0),
        ("2026-11-30T14:00:00Z", 0, 0),
        ("2026-11-30T15:00:00Z", 2, 20),
        ("2026-11-30T16:00:00Z", 0, 0),
    ]
    assert body["totals"] == {"events": 3, "bytes": 30}
    assert body["interval"] == "hour"


async def test_day_interval_sums_hours_into_utc_days(client, world):
    for index, hour in enumerate((0, 5, 23)):
        await world.add(world.project, f"d1-{index}", datetime(2026, 11, 28, hour, 5, tzinfo=UTC), 1, 10)
    await world.add(world.project, "d2", datetime(2026, 11, 29, 0, 0, tzinfo=UTC), 7, 70)
    body = (await get(client, world.project, interval="day",
                      **{"from": "2026-11-27T00:00:00Z", "to": "2026-11-30T00:00:00Z"})).json()
    assert [(d["period_start"], d["events"], d["bytes"]) for d in body["data"]] == [
        ("2026-11-27T00:00:00Z", 0, 0),
        ("2026-11-28T00:00:00Z", 3, 30),
        ("2026-11-29T00:00:00Z", 7, 70),
    ]
    assert body["totals"] == {"events": 10, "bytes": 100}


async def test_defaults_are_the_last_30_days_and_24_hours(client, world):
    day = (await get(client, world.project)).json()
    assert len(day["data"]) == 31  # the partial current day is included
    assert day["data"][-1]["period_start"] == "2026-11-30T00:00:00Z"
    hour = (await get(client, world.project, interval="hour")).json()
    assert len(hour["data"]) == 25
    assert hour["range"]["to"] == "2026-11-30T13:00:00Z"


async def test_naive_timestamps_are_utc_and_offsets_are_converted(client, world):
    await world.add(world.project, "a", T0, 1, 10)
    naive = (await get(client, world.project, interval="hour",
                       **{"from": "2026-11-30T12:00:00", "to": "2026-11-30T13:00:00"})).json()
    offset = (await get(client, world.project, interval="hour",
                        **{"from": "2026-11-30T17:30:00+05:30", "to": "2026-11-30T18:30:00+05:30"})).json()
    assert naive["data"] == offset["data"] == [
        {"period_start": "2026-11-30T12:00:00Z", "events": 1, "bytes": 10}
    ]


async def test_range_end_is_exclusive(client, world):
    await world.add(world.project, "a", T0, 1, 10)
    body = (await get(client, world.project, interval="hour",
                      **{"from": (T0 - timedelta(hours=1)).isoformat(), "to": T0.isoformat()})).json()
    assert body["totals"] == {"events": 0, "bytes": 0}
    assert len(body["data"]) == 1


async def test_outsiders_learn_nothing_from_the_range_either(client, world):
    start = datetime(2026, 1, 1, tzinfo=UTC)
    response = await get(client, uuid4(), interval="hour", **{
        "from": start.isoformat(), "to": (start + timedelta(days=90)).isoformat()})
    assert response.status_code == 404  # not 400: authorization comes first


async def test_range_limit_is_enforced_for_members(client, world):
    start = datetime(2026, 1, 1, tzinfo=UTC)

    async def status(interval, hours):
        return (await get(client, world.project, interval=interval, **{
            "from": start.isoformat(), "to": (start + timedelta(hours=hours)).isoformat()
        })).status_code

    assert await status("hour", MAX_HOURS) == 200
    assert await status("hour", MAX_HOURS + 1) == 400
    assert await status("day", MAX_DAYS * 24) == 200
    assert await status("day", MAX_DAYS * 24 + 24) == 400
    over = await get(client, world.project, interval="hour", **{
        "from": start.isoformat(), "to": (start + timedelta(days=60)).isoformat()})
    assert over.json()["error"]["code"] == "RANGE_TOO_LARGE"


async def test_a_partial_bucket_counts_toward_the_limit(client, world):
    # 31 days plus one minute straddles 745 hour buckets.
    start = datetime(2026, 1, 1, 0, 30, tzinfo=UTC)
    response = await get(client, world.project, interval="hour", **{
        "from": start.isoformat(), "to": (start + timedelta(hours=MAX_HOURS)).isoformat()})
    assert response.status_code == 400


@pytest.mark.parametrize(
    "params",
    [
        {"from": "2026-11-30T12:00:00Z", "to": "2026-11-30T12:00:00Z"},
        {"from": "2026-11-30T13:00:00Z", "to": "2026-11-30T12:00:00Z"},
    ],
)
async def test_empty_or_reversed_range_is_400(client, world, params):
    response = await get(client, world.project, **params)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_RANGE"


@pytest.mark.parametrize(
    "params", [{"interval": "week"}, {"interval": "minute"}, {"from": "yesterday"}, {"to": "x"}]
)
async def test_invalid_parameters_are_422(client, world, params):
    assert (await get(client, world.project, **params)).status_code == 422


async def test_plan_information_comes_from_the_access_context(db, world):
    world.authorizer.grant(
        "tok-plan", world.tenant, world.project, Role.VIEWER,
        retention_days=30, max_query_range_hours=720, max_concurrent_queries=9,
    )
    async with build(db, world.authorizer) as client:
        plan = (await get(client, world.project, "tok-plan")).json()["plan"]
    assert plan == {"retention_days": 30, "max_query_range_hours": 720, "max_concurrent_queries": 9}


async def test_authorizer_answering_for_another_project_is_an_internal_error(db, world):
    world.authorizer.override = world.authorizer.grants[("tok-viewer", world.project)]
    async with build(db, world.authorizer) as client:
        response = await get(client, world.other_project)
    assert response.status_code == 500
    assert str(world.project) not in response.text


@pytest.mark.parametrize("failure", ["unavailable", "unexpected", "hang"])
async def test_authorizer_failures_are_503_or_500_not_leaks(db, world, failure):
    if failure == "unavailable":
        world.authorizer.error = Unavailable("db password=hunter2")
    elif failure == "unexpected":
        world.authorizer.error = RuntimeError("password=hunter2")
    else:
        world.authorizer.hang = True
    async with build(db, world.authorizer, authorize_timeout_seconds=0.05) as client:
        response = await get(client, world.project)
    assert response.status_code == (500 if failure == "unexpected" else 503)
    assert "hunter2" not in response.text


async def test_usage_database_outage_is_503(world, tmp_path):
    from logsphere.control_plane.db import Database

    from tests.usage.helpers import url_for

    broken = Database(url_for(tmp_path))  # a directory: every connection fails
    try:
        async with build(broken, world.authorizer) as client:
            response = await get(client, world.project)
    finally:
        await broken.close()
    assert response.status_code == 503
    assert response.headers.get("retry-after")


async def test_only_get_is_allowed(client, world):
    response = await client.post(f"/v1/projects/{world.project}/usage", headers=auth("tok-owner"))
    assert response.status_code == 405
