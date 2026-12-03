import asyncio
from contextlib import asynccontextmanager
from uuid import UUID

import pytest
from sqlalchemy import func, select

from logsphere.contracts.errors import NotFound, Unauthorized
from logsphere.control_plane.pat_usage import LastUsedTracker
from logsphere.control_plane.providers import SqlKeyVerifier, SqlProjectAuthorizer
from logsphere.control_plane.security import new_pat, parse_ingest_key, parse_pat
from logsphere.control_plane.tables import PersonalAccessToken


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


async def create(h, who, org, cap="member", **extra):
    return await h.call(
        who, "POST", "/v1/personal-access-tokens", 201,
        json={"name": "ci", "organization_id": org, "role_cap": cap, **extra},
    )


@pytest.fixture
async def world(h):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    project = await h.project(owner, org)
    return owner, org, project


def test_formats_never_cross():
    token_id, token = new_pat()
    assert token.startswith("ls_pat_") and parse_pat(token) == token_id
    assert parse_ingest_key(token) is None
    assert parse_pat("ls_ingest_" + "0" * 16 + "_" + "A" * 43) is None


async def test_secret_is_shown_once_and_only_a_keyed_hash_is_stored(h, world):
    owner, org, _ = world
    created = await create(h, owner, org)
    token = created["token"]
    listing = await h.call(owner, "GET", "/v1/personal-access-tokens", 200)
    audit = await h.call(owner, "GET", f"/v1/organizations/{org}/audit-events", 200)
    secret = token.rsplit("_", 1)[-1]
    assert secret not in str(listing) and secret not in str(audit)
    assert "token" not in listing["data"][0]
    async with h.db.read() as session:
        stored = (await session.scalar(select(PersonalAccessToken))).token_hash
    assert stored == h.ctx.secrets.digest("pat", token) and secret not in stored
    assert "pat.created" in await h.audit_actions(owner, org)


async def test_token_works_until_expiry_and_revocation(h, world):
    owner, org, project = world
    short = (await create(h, owner, org, expires_in_days=1))["token"]
    await h.call(None, "GET", f"/v1/projects/{project}", 200, headers=bearer(short))
    h.clock.advance(days=1, minutes=1)
    await h.call(None, "GET", f"/v1/projects/{project}", 401, headers=bearer(short))
    h.clock.advance(days=-1, minutes=-1)
    created = await create(h, owner, org)
    token = created["token"]
    await h.call(None, "GET", f"/v1/projects/{project}", 200, headers=bearer(token))
    await h.call(owner, "DELETE", f"/v1/personal-access-tokens/{created['id']}", 204)
    await h.call(owner, "DELETE", f"/v1/personal-access-tokens/{created['id']}", 204)
    await h.call(None, "GET", f"/v1/projects/{project}", 401, headers=bearer(token))


async def test_tampered_and_foreign_credentials_are_refused(h, world):
    owner, org, project = world
    token = (await create(h, owner, org))["token"]
    key = (await h.api_key(owner, project))["key"]
    flipped = token[:-1] + ("A" if token[-1] != "A" else "B")
    for bad in (flipped, key, owner.refresh, "ls_pat_x"):
        await h.call(None, "GET", f"/v1/projects/{project}", 401, headers=bearer(bad))
    # And the other way round: tokens are not ingestion keys.
    verifier = SqlKeyVerifier(h.db, h.settings)
    with pytest.raises(Unauthorized):
        await verifier.verify(token)
    assert (await verifier.verify(key)).project_id == UUID(project)


async def test_other_users_cannot_see_or_revoke_a_token(h, world):
    owner, org, _ = world
    created = await create(h, owner, org)
    other = await h.signup("other@example.com")
    await h.call(other, "DELETE", f"/v1/personal-access-tokens/{created['id']}", 404)
    assert (await h.call(other, "GET", "/v1/personal-access-tokens", 200))["data"] == []
    await h.call(
        other, "POST", "/v1/personal-access-tokens", 404,
        json={"name": "x", "organization_id": org},
    )


async def test_removed_member_loses_tokens_for_good(h, world):
    owner, org, project = world
    member = await h.join(owner, org, "m@example.com", "member")
    token = (await create(h, member, org))["token"]
    await h.call(None, "GET", f"/v1/projects/{project}", 200, headers=bearer(token))
    await h.call(owner, "DELETE", f"/v1/organizations/{org}/members/{member.id}", 204)
    await h.call(None, "GET", f"/v1/projects/{project}", 401, headers=bearer(token))
    # Added again: the old token must not come back to life.
    await h.invite(owner, org, "m@example.com", "member")
    await h.call(
        member, "POST", "/v1/invitations/accept", 200,
        json={"token": h.mailer.invitation_for("m@example.com")},
    )
    await h.call(None, "GET", f"/v1/projects/{project}", 401, headers=bearer(token))


async def test_token_limit_and_expiry_bounds(make_harness):
    h = await make_harness(max_pats_per_user_and_org=2)
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    await create(h, owner, org)
    await create(h, owner, org)
    await h.call(
        owner, "POST", "/v1/personal-access-tokens", 409,
        json={"name": "x", "organization_id": org},
    )
    await h.call(
        owner, "POST", "/v1/personal-access-tokens", 400,
        json={"name": "x", "organization_id": org, "expires_in_days": 3650},
    )


async def test_query_authorizer_accepts_tokens_with_scope_and_cap(h, world):
    owner, org, project = world
    other_org = await h.organization(owner, "Other")
    other_project = await h.project(owner, other_org)
    created = await create(h, owner, org, "viewer")
    viewer_cap = created["token"]
    authorizer = SqlProjectAuthorizer(h.db, h.settings)
    context = await authorizer.authorize(viewer_cap, UUID(project))
    assert context.role.value == "viewer" and context.tenant_id == UUID(org)
    with pytest.raises(NotFound):
        await authorizer.authorize(viewer_cap, UUID(other_project))
    key = (await h.api_key(owner, project))["key"]
    with pytest.raises(Unauthorized):
        await authorizer.authorize(key, UUID(project))
    await h.call(owner, "DELETE", f"/v1/personal-access-tokens/{created['id']}", 204)
    with pytest.raises(Unauthorized):
        await authorizer.authorize(viewer_cap, UUID(project))


async def test_last_used_is_approximate_and_does_not_flood_writes(h, world):
    owner, org, project = world
    token = (await create(h, owner, org))["token"]
    writes = []
    original = h.db.transaction

    @asynccontextmanager
    async def counting():
        writes.append(1)
        async with original() as session:
            yield session

    h.db.transaction = counting
    try:
        await asyncio.gather(
            *(h.client.get(f"/v1/projects/{project}", headers=bearer(token)) for _ in range(30))
        )
        await h.ctx.pat_usage.drain()
        assert len(writes) == 1  # 30 requests, one write
        await h.client.get(f"/v1/projects/{project}", headers=bearer(token))
        await h.ctx.pat_usage.drain()
        assert len(writes) == 1  # still inside the granularity period
        h.clock.advance(minutes=6)
        await h.client.get(f"/v1/projects/{project}", headers=bearer(token))
        await h.ctx.pat_usage.drain()
        assert len(writes) == 2
    finally:
        h.db.transaction = original
    listing = await h.call(owner, "GET", "/v1/personal-access-tokens", 200)
    assert listing["data"][0]["last_used_at"] is not None


async def test_last_used_failure_never_fails_the_request(h, world, monkeypatch):
    owner, org, project = world
    token = (await create(h, owner, org))["token"]

    def broken(*args, **kwargs):
        raise RuntimeError("database busy")

    monkeypatch.setattr(h.db, "transaction", broken)
    h.ctx.pat_usage._seen.clear()
    await h.call(None, "GET", f"/v1/projects/{project}", 200, headers=bearer(token))
    await h.ctx.pat_usage.drain()


async def test_tracker_is_bounded(h):
    tracker = LastUsedTracker(
        h.db, granularity=h.ctx.options.pat_last_used_granularity, max_pending=2,
        clock=h.clock, max_tracked=5,
    )
    for _ in range(20):
        tracker.touch(new_pat()[0])
    assert len(tracker._tasks) <= 2 and len(tracker._seen) <= 5
    await tracker.drain()


async def test_two_instances_race_revocation_against_use(make_harness):
    a, b = await make_harness(), await make_harness()
    owner = await a.signup("owner@example.com")
    org = await a.organization(owner)
    project = await a.project(owner, org)
    created = await create(a, owner, org)
    token = created["token"]
    revoke = a.client.delete(f"/v1/personal-access-tokens/{created['id']}", headers=owner.auth)
    uses = [b.client.get(f"/v1/projects/{project}", headers=bearer(token)) for _ in range(10)]
    results = await asyncio.gather(revoke, *uses)
    assert results[0].status_code == 204
    assert {r.status_code for r in results[1:]} <= {200, 401}
    for harness in (a, b):
        r = await harness.client.get(f"/v1/projects/{project}", headers=bearer(token))
        assert r.status_code == 401
    async with a.db.read() as session:
        assert await session.scalar(select(func.count()).select_from(PersonalAccessToken)) == 1
