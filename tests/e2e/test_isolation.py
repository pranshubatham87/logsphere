"""Blueprint test 1: nothing of organization A is reachable by organization B."""

from __future__ import annotations

import uuid

import pytest

from tests.e2e.harness import Platform, Tenant, bearer, expect, time_range

NIL = str(uuid.UUID(int=0))


async def populate(stack: Platform, owner: Tenant) -> dict:
    """One of every object that has an id, in the owner's organization."""
    base = f"/v1/projects/{owner.project_id}"
    expect(
        await stack.control.post(
            f"{base}/environments", json={"name": "production"}, headers=owner.auth
        ),
        201,
    )
    expect(
        await stack.control.post(
            f"{base}/field-mappings",
            json={"fields": {"message": "body.text"}},
            headers=owner.auth,
        ),
        201,
    )
    saved = expect(
        await stack.control.post(
            "/v1/queries",
            json={"project_id": owner.project_id, "name": "errors", "query": {"limit": 5}},
            headers=owner.auth,
        ),
        201,
    ).json()["id"]
    invitation = expect(
        await stack.control.post(
            f"/v1/organizations/{owner.org_id}/invitations",
            json={"email": "colleague@example.com"},
            headers=owner.auth,
        ),
        201,
    ).json()["id"]
    token = expect(
        await stack.control.post(
            "/v1/personal-access-tokens",
            json={"name": "ci", "organization_id": owner.org_id},
            headers=owner.auth,
        ),
        201,
    ).json()["id"]
    return {
        "query_id": saved,
        "invitation_id": invitation,
        "token_id": token,
        "version": 1,
        "name": "production",
    }


async def snapshot(stack: Platform, owner: Tenant) -> list:
    """Everything the owner can read about its own organization (not the audit time order)."""
    organization = f"/v1/organizations/{owner.org_id}"
    project = f"/v1/projects/{owner.project_id}"
    paths = [
        organization,
        f"{organization}/members",
        f"{organization}/invitations",
        f"{organization}/audit-events",
        project,
        f"{project}/environments",
        f"{project}/api-keys",
        f"{project}/field-mappings",
        f"/v1/queries?project_id={owner.project_id}",
        "/v1/personal-access-tokens",
    ]
    return [
        expect(await stack.control.get(path, headers=owner.auth), 200).json() for path in paths
    ]


def attacks(a: Tenant, b: Tenant, ids: dict) -> list[tuple[str, str, str, dict | None]]:
    """(method, route template, concrete path, body) using A's identifiers."""
    org, project = a.org_id, a.project_id
    values = {
        "organization_id": org,
        "project_id": project,
        "user_id": a.user_id,
        "invitation_id": ids["invitation_id"],
        "key_id": a.key_id,
        "query_id": ids["query_id"],
        "token_id": ids["token_id"],
        "version": ids["version"],
        "name": ids["name"],
    }
    o, p = "/v1/organizations/{organization_id}", "/v1/projects/{project_id}"
    templates = [
        ("GET", o, None),
        ("PATCH", o, {"name": "stolen"}),
        ("GET", f"{o}/members", None),
        ("PATCH", f"{o}/members/{{user_id}}", {"role": "viewer"}),
        ("DELETE", f"{o}/members/{{user_id}}", None),
        ("GET", f"{o}/invitations", None),
        ("POST", f"{o}/invitations", {"email": b.email, "role": "owner"}),
        ("DELETE", f"{o}/invitations/{{invitation_id}}", None),
        ("GET", f"{o}/audit-events", None),
        ("GET", p, None),
        ("PATCH", p, {"name": "stolen"}),
        ("DELETE", p, None),
        ("GET", f"{p}/environments", None),
        ("POST", f"{p}/environments", {"name": "intruder"}),
        ("DELETE", f"{p}/environments/{{name}}", None),
        ("GET", f"{p}/api-keys", None),
        ("POST", f"{p}/api-keys", {"name": "intruder"}),
        ("DELETE", "/v1/api-keys/{key_id}", None),
        ("GET", f"{p}/field-mappings", None),
        ("POST", f"{p}/field-mappings", {"keep_raw": False}),
        ("GET", f"{p}/field-mappings/{{version}}", None),
        ("PUT", f"{p}/retention", {"retention_days": 1}),
        ("DELETE", "/v1/queries/{query_id}", None),
        ("DELETE", "/v1/personal-access-tokens/{token_id}", None),
        # A token for someone else's organization.
        ("POST", "/v1/personal-access-tokens", {"name": "intruder", "organization_id": org}),
    ]
    built = [(method, t, t.format(**values), body) for method, t, body in templates]
    built += [
        ("GET", "/v1/projects", f"/v1/projects?organization_id={org}", None),
        ("POST", "/v1/projects", "/v1/projects", {"organization_id": org, "name": "intruder"}),
        ("GET", "/v1/queries", f"/v1/queries?project_id={project}", None),
        (
            "POST",
            "/v1/queries",
            "/v1/queries",
            {"project_id": project, "name": "intruder", "query": {}},
        ),
    ]
    return built


# Routes that name no object of a particular organization.
UNSCOPED = {
    ("POST", "/v1/auth/register"),
    ("POST", "/v1/auth/login"),
    ("POST", "/v1/auth/refresh"),
    ("POST", "/v1/auth/logout"),
    ("POST", "/v1/auth/forgot-password"),
    ("POST", "/v1/auth/reset-password"),
    ("GET", "/v1/users/me"),
    ("GET", "/v1/organizations"),
    ("POST", "/v1/organizations"),
    ("POST", "/v1/invitations/accept"),
    # Act only on the caller's own account; they name no object of anyone else.
    ("GET", "/v1/auth/mfa"),
    ("POST", "/v1/auth/mfa/enroll"),
    ("POST", "/v1/auth/mfa/confirm"),
    ("POST", "/v1/auth/mfa/disable"),
    ("POST", "/v1/auth/mfa/recovery-codes"),
    ("POST", "/v1/auth/mfa/verify"),
    ("POST", "/v1/auth/verify-email"),
    ("POST", "/v1/auth/verify-email/request"),
    ("GET", "/v1/personal-access-tokens"),
    ("GET", "/v1/users/me/security-events"),
}


def routes(app) -> set[tuple[str, str]]:
    found = set()
    for path, operations in app.openapi()["paths"].items():
        found |= {(method.upper(), path) for method in operations}
    return found


async def test_no_management_route_crosses_organizations(stack):
    a = await stack.tenant("alpha")
    b = await stack.tenant("bravo")
    ids = await populate(stack, a)
    table = attacks(a, b, ids)

    # A route added later must be added here, or this fails.
    covered = {(method, template) for method, template, _, _ in table}
    assert routes(stack.apps["control-plane"]) - UNSCOPED == covered

    before = await snapshot(stack, a)
    for method, _, path, body in table:
        response = await stack.control.request(method, path, json=body, headers=b.auth)
        expect(response, 404)
        # The same answer as for an id that does not exist: nothing can be probed.
        unknown = path
        for real in (a.org_id, a.project_id, a.key_id, ids["query_id"], ids["token_id"]):
            unknown = unknown.replace(real, NIL)
        fake_body = None
        if body is not None:
            fake_body = {k: (NIL if k.endswith("_id") else v) for k, v in body.items()}
        missing = await stack.control.request(method, unknown, json=fake_body, headers=b.auth)
        assert (missing.status_code, missing.json()["error"]) == (404, response.json()["error"]), (
            method,
            path,
        )
        for secret in (a.email, "alpha"):
            assert secret not in response.text

    # B's own organization or project combined with A's child objects.
    own = f"/v1/organizations/{b.org_id}"
    mixed = [
        ("PATCH", f"{own}/members/{a.user_id}", {"role": "viewer"}),
        ("DELETE", f"{own}/members/{a.user_id}", None),
        ("DELETE", f"{own}/invitations/{ids['invitation_id']}", None),
        ("GET", f"/v1/projects/{b.project_id}/field-mappings/{ids['version']}", None),
        ("DELETE", f"/v1/projects/{b.project_id}/environments/{ids['name']}", None),
    ]
    for method, path, body in mixed:
        expect(await stack.control.request(method, path, json=body, headers=b.auth), 404)

    assert await snapshot(stack, a) == before

    # Lists never include the other organization.
    for path in ("/v1/users/me", "/v1/organizations", "/v1/projects", "/v1/projects?limit=200"):
        text = expect(await stack.control.get(path, headers=b.auth), 200).text
        for foreign in (a.org_id, a.project_id, a.user_id, a.email):
            assert foreign not in text, path


async def test_credentials_only_work_for_their_own_purpose(stack):
    a = await stack.tenant("alpha")
    b = await stack.tenant("bravo")
    ids = await populate(stack, a)

    for key in (a.key, b.key):
        for method, _, path, body in attacks(a, b, ids):
            expect(await stack.control.request(method, path, json=body, headers=bearer(key)), 401)
        for path in ("/v1/users/me", "/v1/organizations", "/v1/projects"):
            expect(await stack.control.get(path, headers=bearer(key)), 401)
        body = {"project_id": a.project_id, "time_range": time_range()}
        for path, extra in (("search", {}), ("fields", {}), ("aggregate", {"interval_seconds": 60})):
            expect(
                await stack.query.post(
                    f"/v1/logs/{path}", json=body | extra, headers=bearer(key)
                ),
                401,
            )
        expect(
            await stack.query.get(
                "/v1/logs/x", params={"project_id": a.project_id}, headers=bearer(key)
            ),
            401,
        )

    # User tokens cannot send logs, and no header or forged key works.
    for token in (a.token, a.refresh, "ls_ingest_" + "0" * 16 + "_" + "A" * 43):
        expect(await stack.ingest(token, [{"message": "x"}]), 401)
    # A's key prefix with B's secret.
    forged = "_".join(a.key.split("_", 3)[:3]) + "_" + b.key.split("_", 3)[3]
    expect(await stack.ingest(forged, [{"message": "x"}]), 401)
    assert await stack.lag() == 0


async def test_ingestion_and_query_stay_inside_the_tenant(stack):
    a = await stack.tenant("alpha")
    b = await stack.tenant("bravo")
    same_ids = [{"event_id": "shared-id", "message": "alpha-only-text", "level": "ERROR"}]
    await stack.accept(a.key, same_ids, idempotency_key="shared-key")
    await stack.accept(
        a.key,
        [{"event_id": "alpha-secret-id", "message": "alpha second", "alpha_field": 1}],
    )
    await stack.accept(
        b.key,
        [{"event_id": "shared-id", "message": "bravo-only-text", "level": "INFO"}],
        idempotency_key="shared-key",
    )
    # The same Idempotency-Key and content in two tenants must not collide.
    first = await stack.accept(a.key, [{"message": "derived"}], idempotency_key="k2")
    second = await stack.accept(b.key, [{"message": "derived"}], idempotency_key="k2")
    assert first["batch_id"] != second["batch_id"]

    # B names A's project, with and without B's key being otherwise valid.
    expect(await stack.ingest(b.key, [{"message": "x"}], project=a.project_id), 403)
    # Tenant fields cannot be supplied beside the events ...
    expect(await stack.ingest(b.key, [{"message": "x"}], tenant_id=a.org_id), 400)
    # ... and inside an event they are only customer data of the sender.
    await stack.accept(
        b.key,
        [{"event_id": "spoof", "message": "spoof", "tenant_id": a.org_id, "project_id": a.project_id}],
    )
    await stack.drain()

    mine = await stack.all_events(a)
    theirs = await stack.all_events(b)
    assert sorted(e["message"] for e in mine) == ["alpha second", "alpha-only-text", "derived"]
    assert sorted(e["message"] for e in theirs) == ["bravo-only-text", "derived", "spoof"]
    owners = dict(
        stack.rows("SELECT project_id, GROUP_CONCAT(DISTINCT tenant_id) FROM logs GROUP BY 1")
    )
    assert owners == {a.project_id: a.org_id, b.project_id: b.org_id}

    # Every query route with A's project and B's token.
    body = {"project_id": a.project_id, "time_range": time_range()}
    for path, extra in (("search", {}), ("fields", {}), ("aggregate", {"interval_seconds": 60})):
        response = await stack.query.post(f"/v1/logs/{path}", json=body | extra, headers=b.auth)
        expect(response, 404)
        unknown = await stack.query.post(
            f"/v1/logs/{path}", json=body | extra | {"project_id": NIL}, headers=b.auth
        )
        assert unknown.json()["error"] == response.json()["error"]
        assert "alpha" not in response.text
        # No tenant override in the body.
        expect(
            await stack.query.post(
                f"/v1/logs/{path}",
                json=body | extra | {"project_id": b.project_id, "tenant_id": a.org_id},
                headers=b.auth,
            ),
            422,
        )

    for event_id in ("shared-id", "alpha-secret-id"):
        expect(
            await stack.query.get(
                f"/v1/logs/{event_id}", params={"project_id": a.project_id}, headers=b.auth
            ),
            404,
        )
    expect(
        await stack.query.get(
            "/v1/logs/alpha-secret-id", params={"project_id": b.project_id}, headers=b.auth
        ),
        404,
    )
    shared = expect(
        await stack.query.get(
            "/v1/logs/shared-id", params={"project_id": b.project_id}, headers=b.auth
        ),
        200,
    ).json()["data"]
    assert shared["message"] == "bravo-only-text"

    # Filters, text search, field discovery and counts in B's project see only B.
    for extra in (
        {"search_text": "alpha"},
        {"filters": [{"field": "event_id", "operator": "equals", "value": "alpha-secret-id"}]},
        {"filters": [{"field": "attributes.alpha_field", "operator": "exists"}]},
    ):
        assert await stack.all_events(b, **extra) == [], extra
    own = {"project_id": b.project_id, "time_range": time_range()}
    fields = expect(await stack.query.post("/v1/logs/fields", json=own, headers=b.auth), 200)
    assert "alpha_field" not in fields.text
    counts = expect(
        await stack.query.post(
            "/v1/logs/aggregate", json=own | {"interval_seconds": 86_400}, headers=b.auth
        ),
        200,
    ).json()["data"]
    assert sum(bucket["count"] for bucket in counts) == 3

    # Logging out takes effect on the next query and the next management call.
    expect(await stack.search(a), 200)
    expect(await stack.control.post("/v1/auth/logout", headers=a.auth), 204)
    expect(await stack.search(a), 401)
    expect(await stack.control.get("/v1/users/me", headers=a.auth), 401)


@pytest.mark.parametrize("path", ["search", "fields", "aggregate"])
async def test_anonymous_queries_are_refused(stack, path):
    body = {"project_id": NIL, "time_range": time_range()}
    expect(await stack.query.post(f"/v1/logs/{path}", json=body), 401)

