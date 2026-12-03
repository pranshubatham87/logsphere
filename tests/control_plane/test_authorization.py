"""Systematic authorization: every route, every role, and a foreign tenant."""

from dataclasses import dataclass
from uuid import uuid4

import pytest
from sqlalchemy import select

from logsphere.control_plane.tables import Base

PUBLIC = {
    ("POST", "/v1/auth/register"),
    ("POST", "/v1/auth/login"),
    ("POST", "/v1/auth/refresh"),
    ("POST", "/v1/auth/forgot-password"),
    ("POST", "/v1/auth/reset-password"),
    # Authenticated by a mailed or challenge token in the body, not by a bearer token.
    ("POST", "/v1/auth/mfa/verify"),
    ("POST", "/v1/auth/verify-email"),
    ("GET", "/health/live"),
    ("GET", "/health/ready"),
    ("GET", "/metrics"),
}
ROLES = ["viewer", "member", "admin", "owner"]


@dataclass(frozen=True)
class Route:
    method: str
    template: str
    # Lowest role allowed; None means any signed-in user (only their own data).
    minimum: str | None
    body: dict | None = None
    success: int = 200
    query: str = ""

    def url(self, ids: dict) -> str:
        return (self.template + self.query).format(**ids)

    def payload(self, ids: dict) -> dict:
        if self.body is None:
            return {}
        return {
            "json": {
                key: value.format(**ids) if isinstance(value, str) else value
                for key, value in self.body.items()
            }
        }


ORG = "/v1/organizations/{organization_id}"
PROJECT = "/v1/projects/{project_id}"

SCOPED = [
    Route("GET", ORG, "viewer"),
    Route("PATCH", ORG, "admin", {"name": "Renamed"}),
    Route("GET", ORG + "/members", "viewer"),
    Route("PATCH", ORG + "/members/{user_id}", "admin", {"role": "member"}),
    Route("DELETE", ORG + "/members/{user_id}", "admin", success=204),
    Route("POST", ORG + "/invitations", "admin", {"email": "new@example.com"}, 201),
    Route("GET", ORG + "/invitations", "admin"),
    Route("DELETE", ORG + "/invitations/{invitation_id}", "admin", success=204),
    Route("GET", ORG + "/audit-events", "admin"),
    Route("POST", "/v1/projects", "admin", {"organization_id": "{organization_id}", "name": "P2"}, 201),
    Route("GET", "/v1/projects", "viewer", query="?organization_id={organization_id}"),
    Route("GET", PROJECT, "viewer"),
    Route("PATCH", PROJECT, "admin", {"name": "Renamed"}),
    Route("DELETE", PROJECT, "admin", success=202),
    Route("POST", PROJECT + "/environments", "admin", {"name": "staging"}, 201),
    Route("GET", PROJECT + "/environments", "viewer"),
    Route("DELETE", PROJECT + "/environments/{name}", "admin", success=204),
    Route("POST", PROJECT + "/api-keys", "admin", {"name": "k2"}, 201),
    Route("GET", PROJECT + "/api-keys", "member"),
    Route("DELETE", "/v1/api-keys/{key_id}", "admin", success=204),
    Route("POST", PROJECT + "/field-mappings", "admin", {"fields": {"message": "msg"}}, 201),
    Route("GET", PROJECT + "/field-mappings", "viewer"),
    Route("GET", PROJECT + "/field-mappings/{version}", "viewer"),
    Route("PUT", PROJECT + "/retention", "admin", {"retention_days": 2}),
    Route(
        "POST",
        "/v1/queries",
        "member",
        {"project_id": "{project_id}", "name": "q2", "query": {}},
        201,
    ),
    Route("GET", "/v1/queries", "viewer", query="?project_id={project_id}"),
    # The seeded query belongs to the owner, so deleting it needs admin.
    Route("DELETE", "/v1/queries/{query_id}", "admin", success=204),
]

# Authenticated routes that carry no tenant id.
PERSONAL = [
    Route("GET", "/v1/users/me", None),
    Route("POST", "/v1/auth/logout", None, success=204),
    Route("POST", "/v1/organizations", None, {"name": "Mine"}, 201),
    Route("GET", "/v1/organizations", None),
    Route("POST", "/v1/invitations/accept", None, {"token": "ls_mgmt_i_bad"}, 400),
    Route("GET", "/v1/users/me/security-events", None),
    Route("POST", "/v1/auth/verify-email/request", None, success=202),
    Route("GET", "/v1/auth/mfa", None),
    Route("POST", "/v1/auth/mfa/enroll", None),
    Route("POST", "/v1/auth/mfa/confirm", None, {"code": "123456"}, 400),
    Route("POST", "/v1/auth/mfa/disable", None, {"code": "123456"}, 409),
    Route("POST", "/v1/auth/mfa/recovery-codes", None, {"code": "123456"}, 409),
    Route(
        "POST", "/v1/personal-access-tokens", None,
        {"name": "t", "organization_id": "{organization_id}"}, 201,
    ),
    Route("GET", "/v1/personal-access-tokens", None),
    Route("DELETE", "/v1/personal-access-tokens/{token_id}", None, success=204),
]


async def seed(h, tag: str):
    """An organization with one of every resource. Returns (ids, accounts by role)."""
    owner = await h.signup(f"owner-{tag}@example.com")
    org = await h.organization(owner, f"Org {tag}")
    people = {"owner": owner}
    for role in ("admin", "member", "viewer"):
        people[role] = await h.join(owner, org, f"{role}-{tag}@example.com", role)
    target = await h.join(owner, org, f"target-{tag}@example.com", "viewer")
    project = await h.project(owner, org, f"Project {tag}")
    key = await h.api_key(owner, project)
    await h.call(owner, "POST", f"/v1/projects/{project}/environments", 201, json={"name": "prod"})
    await h.call(
        owner, "POST", f"/v1/projects/{project}/field-mappings", 201,
        json={"fields": {"message": f"msg_{tag}"}},
    )
    query = await h.call(
        owner, "POST", "/v1/queries", 201,
        json={"project_id": project, "name": f"secret query {tag}", "query": {}},
    )
    invitation = await h.invite(owner, org, f"pending-{tag}@example.com", "member")
    ids = {
        "organization_id": org,
        "user_id": target.id,
        "invitation_id": invitation,
        "project_id": project,
        "name": "prod",
        "key_id": key["id"],
        "version": 1,
        "query_id": query["id"],
        "token_id": str(uuid4()),
    }
    return ids, people, key["key"]


async def snapshot(h) -> dict:
    """All business data (login bookkeeping excluded)."""
    skip = {
        "sessions", "refresh_tokens", "auth_throttle", "password_reset_tokens",
        "personal_access_tokens", "mfa_challenges",
    }
    async with h.db.read() as session:
        return {
            table.name: sorted(
                (repr(tuple(row)) for row in await session.execute(select(table))),
            )
            for table in Base.metadata.sorted_tables
            if table.name not in skip
        }


def app_routes(app) -> set[tuple[str, str]]:
    # The OpenAPI schema omits the hidden health routes and the documentation pages.
    paths = app.openapi()["paths"]
    return {(method.upper(), path) for path, operations in paths.items() for method in operations}


async def test_every_route_is_covered_by_these_tests(h):
    covered = {(r.method, r.template) for r in SCOPED + PERSONAL} | PUBLIC
    routes = app_routes(h.app)
    assert len(routes) >= 30
    assert routes - covered == set()
    assert {(r.method, r.template) for r in SCOPED + PERSONAL} - routes == set()


async def test_every_protected_route_rejects_missing_and_wrong_credentials(h):
    ids, people, ingest_key = await seed(h, "a")
    before = await snapshot(h)
    owner = people["owner"]
    bad = [
        {},
        {"Authorization": f"Bearer {ingest_key}"},
        {"Authorization": f"Bearer {owner.refresh}"},
        {"Authorization": f"Bearer {owner.access[:-1]}{'A' if owner.access[-1] != 'A' else 'B'}"},
        {"Authorization": f"Basic {owner.access}"},
    ]
    for route in SCOPED + PERSONAL:
        for headers in bad:
            response = await h.client.request(
                route.method, route.url(ids), headers=headers, **route.payload(ids)
            )
            assert response.status_code == 401, (route, headers, response.text)
    assert await snapshot(h) == before


async def test_a_foreign_tenant_cannot_read_or_change_anything(h):
    theirs, _, _ = await seed(h, "b")
    mine, people, my_key = await seed(h, "a")
    before = await snapshot(h)
    missing = {k: (str(uuid4()) if k.endswith("_id") else v) for k, v in theirs.items()}
    for role in ROLES:
        for route in SCOPED:
            response = await h.client.request(
                route.method,
                route.url(theirs),
                headers=people[role].auth,
                **route.payload(theirs),
            )
            assert response.status_code == 404, (role, route, response.text)
            assert "Org b" not in response.text and "secret query b" not in response.text
            # Indistinguishable from an id that does not exist.
            absent = await h.client.request(
                route.method,
                route.url(missing),
                headers=people[role].auth,
                **route.payload(missing),
            )
            assert absent.status_code == 404
            assert absent.json()["error"] == response.json()["error"], route
    assert await snapshot(h) == before


async def test_own_parent_with_foreign_child_ids_is_refused(h):
    theirs, _, _ = await seed(h, "b")
    mine, people, _ = await seed(h, "a")
    await h.call(
        people["owner"], "DELETE", f"/v1/projects/{mine['project_id']}/environments/prod", 204
    )
    before = await snapshot(h)
    owner = people["owner"]
    foreign_user = theirs["user_id"]
    org, project = mine["organization_id"], mine["project_id"]
    await h.call(
        owner, "PATCH", f"/v1/organizations/{org}/members/{foreign_user}", 404,
        json={"role": "admin"},
    )
    await h.call(owner, "DELETE", f"/v1/organizations/{org}/members/{foreign_user}", 404)
    await h.call(
        owner, "DELETE", f"/v1/organizations/{org}/invitations/{theirs['invitation_id']}", 404
    )
    # "prod" exists only in the other tenant now.
    await h.call(owner, "DELETE", f"/v1/projects/{project}/environments/prod", 404)
    await h.call(owner, "GET", f"/v1/projects/{project}/field-mappings/2", 404)
    mapping = await h.call(owner, "GET", f"/v1/projects/{project}/field-mappings/1", 200)
    assert mapping["fields"] == {"message": "msg_a"}
    assert await snapshot(h) == before


async def test_lists_contain_only_the_callers_tenant(h):
    theirs, _, _ = await seed(h, "b")
    mine, people, _ = await seed(h, "a")
    for role in ROLES:
        who = people[role]
        orgs = await h.call(who, "GET", "/v1/organizations", 200)
        assert [o["id"] for o in orgs["data"]] == [mine["organization_id"]]
        projects = await h.call(who, "GET", "/v1/projects", 200)
        assert [p["id"] for p in projects["data"]] == [mine["project_id"]]
        me = await h.call(who, "GET", "/v1/users/me", 200)
        assert [o["id"] for o in me["organizations"]] == [mine["organization_id"]]
    audit = await h.call(
        people["owner"], "GET",
        f"/v1/organizations/{mine['organization_id']}/audit-events?limit=200", 200,
    )
    assert theirs["project_id"] not in str(audit)
    queries = await h.call(
        people["owner"], "GET", f"/v1/queries?project_id={mine['project_id']}", 200
    )
    assert [q["id"] for q in queries["data"]] == [mine["query_id"]]


@pytest.mark.parametrize("route", SCOPED, ids=lambda r: f"{r.method} {r.template}")
async def test_each_role_is_limited(h, route):
    ids, people, _ = await seed(h, "a")
    minimum = ROLES.index(route.minimum)
    before = await snapshot(h)
    for role in ROLES[:minimum]:
        response = await h.client.request(
            route.method, route.url(ids), headers=people[role].auth, **route.payload(ids)
        )
        assert response.status_code == 403, (role, response.text)
        assert await snapshot(h) == before
    await h.call(
        people[route.minimum], route.method, route.url(ids), route.success, **route.payload(ids)
    )
    changed = await snapshot(h) != before
    assert changed == (route.method != "GET")


async def test_admin_cannot_touch_owners_or_make_one(h):
    ids, people, _ = await seed(h, "a")
    org, admin, owner = ids["organization_id"], people["admin"], people["owner"]
    base = f"/v1/organizations/{org}"
    owner_invitation = await h.invite(owner, org, "future-owner@example.com", "owner")
    before = await snapshot(h)
    await h.call(admin, "PATCH", f"{base}/members/{owner.id}", 403, json={"role": "viewer"})
    await h.call(admin, "PATCH", f"{base}/members/{admin.id}", 403, json={"role": "owner"})
    await h.call(admin, "PATCH", f"{base}/members/{ids['user_id']}", 403, json={"role": "owner"})
    await h.call(admin, "DELETE", f"{base}/members/{owner.id}", 403)
    await h.call(
        admin, "POST", f"{base}/invitations", 403,
        json={"email": "x@example.com", "role": "owner"},
    )
    await h.call(
        admin, "POST", f"{base}/invitations", 403,
        json={"email": "future-owner@example.com", "role": "viewer"},
    )
    await h.call(admin, "DELETE", f"{base}/invitations/{owner_invitation}", 403)
    assert await snapshot(h) == before


async def test_anyone_may_leave_and_loses_access_at_once(h):
    ids, people, _ = await seed(h, "a")
    viewer, org = people["viewer"], ids["organization_id"]
    await h.call(viewer, "DELETE", f"/v1/organizations/{org}/members/{viewer.id}", 204)
    await h.call(viewer, "GET", f"/v1/organizations/{org}", 404)
    await h.call(viewer, "GET", f"/v1/projects/{ids['project_id']}", 404)


async def test_members_manage_only_their_own_saved_queries(h):
    ids, people, _ = await seed(h, "a")
    member, project = people["member"], ids["project_id"]
    own = await h.call(
        member, "POST", "/v1/queries", 201,
        json={"project_id": project, "name": "mine", "query": {}},
    )
    await h.call(member, "DELETE", f"/v1/queries/{ids['query_id']}", 403)
    await h.call(member, "DELETE", f"/v1/queries/{own['id']}", 204)
    # Demoted to viewer, the former author can no longer delete.
    again = await h.call(
        member, "POST", "/v1/queries", 201,
        json={"project_id": project, "name": "mine", "query": {}},
    )
    await h.call(
        people["owner"], "PATCH",
        f"/v1/organizations/{ids['organization_id']}/members/{member.id}", 200,
        json={"role": "viewer"},
    )
    await h.call(member, "DELETE", f"/v1/queries/{again['id']}", 403)


# ---- personal access tokens go through the same table ----------------------------------


async def make_token(h, who, org, cap, **extra) -> str:
    body = await h.call(
        who, "POST", "/v1/personal-access-tokens", 201,
        json={"name": f"t-{cap}", "organization_id": org, "role_cap": cap, **extra},
    )
    return body["token"]


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.parametrize("route", SCOPED, ids=lambda r: f"{r.method} {r.template}")
async def test_each_token_role_cap_is_limited_like_a_role(h, route):
    ids, people, _ = await seed(h, "a")
    org = ids["organization_id"]
    minimum = ROLES.index(route.minimum)
    # The seeded query belongs to the owner, who may delete it at any cap: use another creator.
    creator = people["admin" if route.template == "/v1/queries/{query_id}" else "owner"]
    tokens = {
        cap: await make_token(h, creator, org, cap)
        for cap in ROLES if ROLES.index(cap) <= ROLES.index("admin" if creator is people["admin"] else "owner")
    }
    before = await snapshot(h)
    for cap in ROLES[:minimum]:
        response = await h.client.request(
            route.method, route.url(ids), headers=bearer(tokens[cap]), **route.payload(ids)
        )
        assert response.status_code == 403, (cap, response.text)
        assert await snapshot(h) == before
    response = await h.client.request(
        route.method, route.url(ids), headers=bearer(tokens[route.minimum]), **route.payload(ids)
    )
    assert response.status_code == route.success, response.text
    assert (await snapshot(h) != before) == (route.method != "GET")


async def test_a_token_is_capped_by_the_creators_current_role(h):
    ids, people, _ = await seed(h, "a")
    org, project = ids["organization_id"], ids["project_id"]
    token = await make_token(h, people["admin"], org, "admin")
    await h.call(people["owner"], "PATCH", f"/v1/organizations/{org}/members/{people['admin'].id}",
                 200, json={"role": "viewer"})
    await h.call(None, "GET", f"/v1/projects/{project}", 200, headers=bearer(token))
    response = await h.client.patch(
        f"/v1/projects/{project}", json={"name": "x"}, headers=bearer(token)
    )
    assert response.status_code == 403
    # A cap above the creator's own role cannot be created.
    await h.call(people["member"], "POST", "/v1/personal-access-tokens", 403,
                 json={"name": "t", "organization_id": org, "role_cap": "admin"})


async def test_token_cannot_reach_another_organization_of_the_same_user(h):
    theirs, _, _ = await seed(h, "b")
    mine, people, _ = await seed(h, "a")
    owner = people["owner"]
    other_org = await h.organization(owner, "Second")
    other_project = await h.project(owner, other_org)
    token = await make_token(h, owner, mine["organization_id"], "owner")
    headers = bearer(token)
    for url in (f"/v1/organizations/{other_org}", f"/v1/projects/{other_project}",
                f"/v1/projects/{other_project}/api-keys", f"/v1/organizations/{other_org}/members"):
        assert (await h.client.get(url, headers=headers)).status_code == 404, url
        assert (await h.client.get(url, headers=owner.auth)).status_code == 200, url
    orgs = await h.call(None, "GET", "/v1/organizations", 200, headers=headers)
    assert [o["id"] for o in orgs["data"]] == [mine["organization_id"]]
    projects = await h.call(None, "GET", "/v1/projects", 200, headers=headers)
    assert [p["id"] for p in projects["data"]] == [mine["project_id"]]
    missing = await h.client.get(f"/v1/projects/{uuid4()}", headers=headers)
    foreign = await h.client.get(f"/v1/projects/{theirs['project_id']}", headers=headers)
    assert missing.status_code == foreign.status_code == 404
    assert missing.json()["error"] == foreign.json()["error"]


async def test_account_level_routes_refuse_tokens(h):
    ids, people, _ = await seed(h, "a")
    token = await make_token(h, people["owner"], ids["organization_id"], "owner")
    before = await snapshot(h)
    for route in PERSONAL:
        if (route.method, route.template) == ("GET", "/v1/organizations"):
            continue  # a token may list: it sees only its own organization (tested above)
        response = await h.client.request(
            route.method, route.url(ids), headers=bearer(token), **route.payload(ids)
        )
        assert response.status_code == 401, (route, response.text)
    assert await snapshot(h) == before


async def test_a_token_cannot_make_its_creator_leave(h):
    ids, people, _ = await seed(h, "a")
    org, viewer = ids["organization_id"], people["viewer"]
    token = await make_token(h, viewer, org, "viewer")
    await h.call(None, "DELETE", f"/v1/organizations/{org}/members/{viewer.id}", 403,
                 headers=bearer(token))
    await h.call(viewer, "GET", f"/v1/organizations/{org}", 200)
