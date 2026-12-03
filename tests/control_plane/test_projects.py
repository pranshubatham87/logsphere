import asyncio
import json
import re
from pathlib import Path
from uuid import UUID

import pytest
from sqlalchemy.engine import make_url

from logsphere.contracts.errors import BadRequest, Unauthorized
from logsphere.control_plane.organizations import set_plan
from logsphere.control_plane.providers import SqlKeyVerifier


async def setup(h, plan: str | None = None):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    if plan:
        await set_plan(h.ctx, UUID(org), plan)
    project = await h.project(owner, org)
    return owner, org, project


async def test_project_limits_and_retention_follow_the_plan(h):
    owner, org, project = await setup(h)
    base = f"/v1/projects/{project}"
    assert (await h.call(owner, "GET", base, 200))["retention_days"] == 3
    for days, status in [(4, 409), (0, 422), (-1, 422), (3, 200), (1, 200)]:
        await h.call(owner, "PUT", f"{base}/retention", status, json={"retention_days": days})
    await h.call(
        owner, "POST", "/v1/projects", 409,
        json={"organization_id": org, "name": "n", "retention_days": 30},
    )
    await h.project(owner, org)
    await h.project(owner, org)
    refused = await h.call(
        owner, "POST", "/v1/projects", 409, json={"organization_id": org, "name": "n"}
    )
    assert refused["error"]["code"] == "PLAN_LIMIT"

    await set_plan(h.ctx, UUID(org), "business")
    await h.call(owner, "PUT", f"{base}/retention", 200, json={"retention_days": 30})
    await h.project(owner, org)
    # A downgrade caps retention without losing the setting.
    await set_plan(h.ctx, UUID(org), "developer")
    assert (await h.call(owner, "GET", base, 200))["retention_days"] == 7
    await set_plan(h.ctx, UUID(org), "business")
    assert (await h.call(owner, "GET", base, 200))["retention_days"] == 30
    with pytest.raises(BadRequest):
        await set_plan(h.ctx, UUID(org), "platinum")
    assert (await h.audit_actions(owner, org)).count("organization.plan_changed") == 3


async def test_project_limit_holds_under_concurrency(make_harness):
    one, two = await make_harness(), await make_harness()
    owner = await one.signup("owner@example.com")
    org = await one.organization(owner)
    responses = await asyncio.gather(
        *(
            h.client.post(
                "/v1/projects", headers=owner.auth, json={"organization_id": org, "name": "p"}
            )
            for h in (one, two)
            for _ in range(5)
        )
    )
    assert sorted(r.status_code for r in responses) == [201] * 3 + [409] * 7


async def test_api_key_is_shown_once_and_only_a_hash_is_stored(h):
    owner, _, project = await setup(h)
    created = await h.api_key(owner, project, "primary")
    token = created["key"]
    assert re.fullmatch(r"ls_ingest_[0-9a-f]{16}_[A-Za-z0-9_-]{43}", token)
    assert token.startswith(f"ls_ingest_{created['prefix']}_")
    assert created["scopes"] == ["logs:ingest"]
    other = await h.api_key(owner, project, "second")
    assert other["key"] != token and other["prefix"] != created["prefix"]
    listed = await h.call(owner, "GET", f"/v1/projects/{project}/api-keys", 200)
    secret = token.split("_", 3)[3]
    assert secret not in json.dumps(listed)
    assert all("key" not in k and "key_hash" not in k for k in listed["data"])
    path = Path(make_url(h.settings.database_url).database)
    stored = b"".join(p.read_bytes() for p in path.parent.glob(path.name + "*"))
    assert created["prefix"].encode() in stored and secret.encode() not in stored


async def test_revocation_is_immediate_across_instances(make_harness, settings):
    one, two = await make_harness(), await make_harness()
    owner, _, project = await setup(one)
    keep = await one.api_key(owner, project)
    drop = await one.api_key(owner, project)
    verifier = SqlKeyVerifier(two.db, settings)
    await verifier.verify(drop["key"])
    await one.call(owner, "DELETE", f"/v1/api-keys/{drop['id']}", 204)
    with pytest.raises(Unauthorized):
        await verifier.verify(drop["key"])
    await verifier.verify(keep["key"])
    listed = await one.call(owner, "GET", f"/v1/projects/{project}/api-keys", 200)
    revoked = {k["id"]: k["revoked_at"] for k in listed["data"]}
    assert revoked[drop["id"]] and revoked[keep["id"]] is None


async def test_active_key_limit_and_scope_validation(make_harness):
    one = await make_harness(max_active_keys_per_project=2)
    two = await make_harness(max_active_keys_per_project=2)
    owner, _, project = await setup(one)
    url = f"/v1/projects/{project}/api-keys"
    for scopes in ([], ["logs:read"], ["*"]):
        await one.call(owner, "POST", url, 422, json={"name": "k", "scopes": scopes})
    responses = await asyncio.gather(
        *(
            h.client.post(url, headers=owner.auth, json={"name": "k"})
            for h in (one, two)
            for _ in range(3)
        )
    )
    assert sorted(r.status_code for r in responses) == [201, 201] + [409] * 4
    first = next(r.json() for r in responses if r.status_code == 201)
    await one.call(owner, "DELETE", f"/v1/api-keys/{first['id']}", 204)
    await one.api_key(owner, project)


async def test_concurrent_mapping_creation_gives_unique_contiguous_versions(make_harness):
    one, two = await make_harness(), await make_harness()
    owner, _, project = await setup(one)
    url = f"/v1/projects/{project}/field-mappings"
    responses = await asyncio.gather(
        *(
            h.client.post(url, headers=owner.auth, json={"fields": {"message": f"m{n}{i}"}})
            for n, h in enumerate((one, two))
            for i in range(10)
        )
    )
    assert [r.status_code for r in responses] == [201] * 20, [r.text for r in responses]
    assert sorted(r.json()["version"] for r in responses) == list(range(1, 21))
    # Each version still holds what its creator sent.
    for response in responses:
        body = response.json()
        stored = await two.call(owner, "GET", f"{url}/{body['version']}", 200)
        assert stored["fields"] == body["fields"]
    newest = await one.call(owner, "GET", f"{url}?limit=3", 200)
    assert [m["version"] for m in newest["data"]] == [20, 19, 18]
    older = await one.call(owner, "GET", f"{url}?limit=200&before_version=18", 200)
    assert [m["version"] for m in older["data"]] == list(range(17, 0, -1))


async def test_mapping_versions_are_immutable_and_bounded(make_harness):
    h = await make_harness(max_mapping_versions=2)
    owner, _, project = await setup(h)
    url = f"/v1/projects/{project}/field-mappings"
    first = await h.call(
        owner, "POST", url, 201,
        json={
            "fields": {"level": "log.type", "timestamp": "datetime"},
            "defaults": {"service": "api"},
            "redact_fields": ["email"],
            "keep_raw": False,
        },
    )
    await h.call(owner, "POST", url, 201, json={"fields": {"level": "other"}})
    await h.call(owner, "POST", url, 409, json={})
    assert await h.call(owner, "GET", f"{url}/1", 200) == first
    for method in ("put", "patch", "delete"):
        response = await h.client.request(method, f"{url}/1", headers=owner.auth)
        assert response.status_code == 405


@pytest.mark.parametrize(
    "body",
    [
        {"fields": {"tenant_id": "x"}},
        {"fields": {"message": ""}},
        {"fields": {"message": "a..b"}},
        {"fields": {"message": "a" * 257}},
        {"fields": {"message": ".".join("a" * 17)}},
        {"fields": {"message": "a\x00"}},
        {"fields": {"message": 3}},
        {"defaults": {"project_id": "x"}},
        {"defaults": {"service": "x" * 1025}},
        {"redact_fields": ["a"] * 101},
        {"redact_fields": [""]},
        {"version": 9},
    ],
)
async def test_mapping_input_is_validated(h, body):
    owner, _, project = await setup(h)
    url = f"/v1/projects/{project}/field-mappings"
    await h.call(owner, "POST", url, 422, json=body)
    assert (await h.call(owner, "GET", url, 200))["data"] == []


async def test_environments(make_harness):
    h = await make_harness(max_environments_per_project=2)
    owner, _, project = await setup(h)
    url = f"/v1/projects/{project}/environments"
    for bad in ["", "a b", "a/b", "x" * 65, "prod\n", ".", ".."]:
        await h.call(owner, "POST", url, 422, json={"name": bad})
    await h.call(owner, "POST", url, 201, json={"name": "production"})
    await h.call(owner, "POST", url, 409, json={"name": "production"})
    await h.call(owner, "POST", url, 201, json={"name": "eu.staging-1"})
    await h.call(owner, "POST", url, 409, json={"name": "third"})
    await h.call(owner, "DELETE", f"{url}/eu.staging-1", 204)
    await h.call(owner, "DELETE", f"{url}/eu.staging-1", 404)
    listed = await h.call(owner, "GET", url, 200)
    assert [e["name"] for e in listed["data"]] == ["production"]


async def test_saved_queries_keep_typed_filters_and_reject_unsafe_ones(make_harness):
    h = await make_harness(max_saved_queries_per_project=1)
    owner, _, project = await setup(h)

    async def save(query, status):
        response = await h.client.post(
            "/v1/queries",
            headers={**owner.auth, "content-type": "application/json"},
            content=json.dumps({"project_id": project, "name": "q", "query": query}),
        )
        assert response.status_code == status, (query, response.text)
        return response.json()

    for bad in [
        {"sql": "select 1"},
        {"filters": [{"field": "tenant_id", "operator": "equals", "value": "x"}]},
        {"filters": [{"field": "attributes.a') --", "operator": "equals", "value": "x"}]},
        {"limit": 1001},
        {"search_text": "x\x00"},
        {"search_text": "\ud800"},
        {"filters": [{"field": "service", "operator": "in", "value": ["\udfff"]}]},
        {"filters": [{"field": "attributes.n", "operator": "gt", "value": float("inf")}]},
        {"filters": [{"field": "level", "operator": "equals", "value": "E"}] * 21},
    ]:
        await save(bad, 422)
    filters = [
        {"field": "attributes.n", "operator": "equals", "value": 1},
        {"field": "attributes.s", "operator": "in", "value": ["1", "2"]},
        {"field": "attributes.b", "operator": "equals", "value": True},
    ]
    saved = await save({"filters": filters, "range_seconds": 3600}, 201)
    await save({}, 409)
    listed = await h.call(owner, "GET", f"/v1/queries?project_id={project}", 200)
    assert listed["data"] == [saved]
    values = [f["value"] for f in listed["data"][0]["query"]["filters"]]
    assert values == [1, ["1", "2"], True] and type(values[0]) is int and values[2] is True


async def test_pagination_is_bounded(h):
    owner, org, project = await setup(h)
    for url in (
        "/v1/organizations",
        "/v1/projects",
        f"/v1/organizations/{org}/members",
        f"/v1/projects/{project}/api-keys",
        f"/v1/organizations/{org}/audit-events",
        f"/v1/projects/{project}/field-mappings",
    ):
        await h.call(owner, "GET", f"{url}?limit=100000", 422)
        await h.call(owner, "GET", f"{url}?limit=0", 422)


async def test_oversized_request_is_refused(h):
    owner, _, project = await setup(h)
    response = await h.client.post(
        "/v1/queries", headers=owner.auth, content=b"x" * (h.settings.max_request_bytes + 1)
    )
    assert response.status_code == 413


async def test_pending_deletion_blocks_changes_but_allows_revocation(h):
    owner, org, project = await setup(h)
    key = await h.api_key(owner, project)
    base = f"/v1/projects/{project}"
    body = await h.call(owner, "DELETE", base, 202)
    assert body["status"] == "pending_deletion"
    repeated = await h.call(owner, "DELETE", base, 202)
    assert repeated["deletion_requested_at"] == body["deletion_requested_at"]
    assert (await h.call(owner, "GET", base, 200))["status"] == "pending_deletion"
    for method, url, payload in [
        ("PATCH", base, {"name": "n"}),
        ("POST", f"{base}/api-keys", {"name": "n"}),
        ("POST", f"{base}/field-mappings", {}),
        ("PUT", f"{base}/retention", {"retention_days": 1}),
        ("POST", f"{base}/environments", {"name": "n"}),
        ("POST", "/v1/queries", {"project_id": project, "name": "n", "query": {}}),
    ]:
        refused = await h.call(owner, method, url, 409, json=payload)
        assert refused["error"]["code"] == "PROJECT_NOT_ACTIVE"
    await h.call(owner, "DELETE", f"/v1/api-keys/{key['id']}", 204)
    # It still counts against the plan until its data is gone.
    await h.project(owner, org)
    await h.project(owner, org)
    await h.call(owner, "POST", "/v1/projects", 409, json={"organization_id": org, "name": "n"})


async def test_key_creation_cannot_race_past_project_deletion(make_harness, settings):
    one, two = await make_harness(), await make_harness()
    owner, _, project = await setup(one)
    base = f"/v1/projects/{project}"
    responses = await asyncio.gather(
        *(two.client.post(f"{base}/api-keys", headers=owner.auth, json={"name": "k"})
          for _ in range(4)),
        one.client.delete(base, headers=owner.auth),
        *(two.client.post(f"{base}/api-keys", headers=owner.auth, json={"name": "k"})
          for _ in range(4)),
    )
    assert responses[4].status_code == 202
    verifier = SqlKeyVerifier(one.db, settings)
    from logsphere.contracts.errors import Forbidden

    for response in responses[:4] + responses[5:]:
        assert response.status_code in (201, 409)
        if response.status_code == 201:
            with pytest.raises(Forbidden):
                await verifier.verify(response.json()["key"])
