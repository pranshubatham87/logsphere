import asyncio
from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select, text

from logsphere.control_plane.context import Limit
from logsphere.control_plane.tables import Member, Organization, Project


async def owners(h, org) -> int:
    async with h.db.read() as session:
        return await session.scalar(
            select(func.count())
            .select_from(Member)
            .where(Member.role == "owner", Member.organization_id == UUID(org))
        )


async def two_owners(one, two):
    a = await one.signup("a@example.com")
    org = await one.organization(a)
    b = await one.join(a, org, "b@example.com", "owner")
    return a, b, org


async def test_last_owner_cannot_be_demoted_or_removed(h):
    a = await h.signup("a@example.com")
    org = await h.organization(a)
    url = f"/v1/organizations/{org}/members/{a.id}"
    demoted = await h.call(a, "PATCH", url, 409, json={"role": "admin"})
    removed = await h.call(a, "DELETE", url, 409)
    assert demoted["error"]["code"] == removed["error"]["code"] == "LAST_OWNER"
    # Keeping the role is not a demotion.
    await h.call(a, "PATCH", url, 200, json={"role": "owner"})
    assert await owners(h, org) == 1


@pytest.mark.parametrize("action", ["demote_each_other", "demote_self", "leave", "remove_each_other"])
async def test_owners_cannot_race_each_other_to_zero(make_harness, action):
    one, two = await make_harness(), await make_harness()
    a, b, org = await two_owners(one, two)
    base = f"/v1/organizations/{org}/members"

    def request(h, actor, other):
        if action == "demote_each_other":
            return h.client.patch(f"{base}/{other.id}", headers=actor.auth, json={"role": "admin"})
        if action == "demote_self":
            return h.client.patch(f"{base}/{actor.id}", headers=actor.auth, json={"role": "admin"})
        target = actor if action == "leave" else other
        return h.client.delete(f"{base}/{target.id}", headers=actor.auth)

    for _ in range(5):
        responses = await asyncio.gather(request(one, a, b), request(two, b, a))
        succeeded = [r for r in responses if r.status_code < 300]
        assert len(succeeded) == 1, [r.text for r in responses]
        loser = next(r for r in responses if r.status_code >= 300)
        assert loser.status_code in (403, 404, 409), loser.text
        assert await owners(one, org) == 1
        await restore_two_owners(one, org, (a, b))
        assert await owners(one, org) == 2


async def restore_two_owners(h, org, accounts):
    async with h.db.transaction() as session:
        for account in accounts:
            member = await session.get(Member, (UUID(org), UUID(account.id)))
            if member is None:
                session.add(
                    Member(
                        organization_id=UUID(org),
                        user_id=UUID(account.id),
                        role="owner",
                        created_at=h.clock(),
                    )
                )
            else:
                member.role = "owner"


async def test_many_owners_leaving_at_once_leaves_exactly_one(make_harness):
    one, two = await make_harness(), await make_harness()
    first = await one.signup("o0@example.com")
    org = await one.organization(first)
    everyone = [first] + [
        await one.join(first, org, f"o{n}@example.com", "owner") for n in range(1, 6)
    ]
    responses = await asyncio.gather(
        *(
            (one, two)[n % 2].client.delete(
                f"/v1/organizations/{org}/members/{who.id}", headers=who.auth
            )
            for n, who in enumerate(everyone)
        )
    )
    assert sorted(r.status_code for r in responses) == [204] * 5 + [409]
    assert await owners(one, org) == 1


async def accept(h, who, token):
    return await h.client.post("/v1/invitations/accept", headers=who.auth, json={"token": token})


async def test_invitation_is_bound_to_the_address_and_single_use(make_harness):
    one, two = await make_harness(), await make_harness()
    owner = await one.signup("owner@example.com")
    org = await one.organization(owner)
    invited = await one.signup("invited@example.com")
    thief = await one.signup("thief@example.com")
    created = await one.call(
        owner, "POST", f"/v1/organizations/{org}/invitations", 201,
        json={"email": "Invited@Example.com", "role": "admin"},
    )
    token = one.mailer.invitation_for("invited@example.com")
    listed = await one.call(owner, "GET", f"/v1/organizations/{org}/invitations", 200)
    assert token not in str(created) + str(listed)

    stolen = await accept(one, thief, token)
    assert stolen.status_code == 400 and stolen.json()["error"]["code"] == "INVALID_TOKEN"
    forged = token[: len("ls_mgmt_i_") + 32] + "_" + "C" * 43
    assert (await accept(one, invited, forged)).status_code == 400

    responses = await asyncio.gather(*(accept(h, invited, token) for h in (one, two, one, two)))
    assert sorted(r.status_code for r in responses) == [200, 400, 400, 400]
    members = await one.call(owner, "GET", f"/v1/organizations/{org}/members", 200)
    assert sorted((m["email"], m["role"]) for m in members["data"]) == [
        ("invited@example.com", "admin"),
        ("owner@example.com", "owner"),
    ]


async def test_expired_revoked_and_replaced_invitations_fail(h, clock):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    invited = await h.signup("invited@example.com")
    base = f"/v1/organizations/{org}/invitations"

    first = await h.invite(owner, org, invited.email, "member")
    old = h.mailer.invitation_for(invited.email)
    second = await h.invite(owner, org, invited.email, "viewer")
    new = h.mailer.invitation_for(invited.email)
    assert first != second
    assert (await accept(h, invited, old)).status_code == 400
    await h.call(owner, "DELETE", f"{base}/{second}", 204)
    assert (await accept(h, invited, new)).status_code == 400
    await h.invite(owner, org, invited.email, "viewer")
    clock.advance(days=8)
    owner = await h.login(owner.email)
    invited = await h.login(invited.email)
    assert (await accept(h, invited, h.mailer.invitation_for(invited.email))).status_code == 400
    assert (await h.call(owner, "GET", base, 200))["data"] == []


async def test_invitation_dies_when_the_inviter_loses_the_right(h):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    admin = await h.join(owner, org, "admin@example.com", "admin")
    invited = await h.signup("invited@example.com")
    await h.invite(admin, org, invited.email, "admin")
    token = h.mailer.invitation_for(invited.email)
    await h.call(
        owner, "PATCH", f"/v1/organizations/{org}/members/{admin.id}", 200,
        json={"role": "member"},
    )
    assert (await accept(h, invited, token)).status_code == 400
    await h.call(invited, "GET", f"/v1/organizations/{org}", 404)


async def test_removed_member_cannot_return_with_an_old_invitation(h):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    member = await h.join(owner, org, "member@example.com", "member")
    await h.call(owner, "DELETE", f"/v1/organizations/{org}/members/{member.id}", 204)
    # The accepted token cannot be replayed.
    token = h.mailer.invitation_for(member.email)
    assert (await accept(h, member, token)).status_code == 400
    await h.call(member, "GET", f"/v1/organizations/{org}", 404)


async def test_invitation_never_changes_an_existing_membership(h):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    other = await h.signup("other@example.com")
    await h.invite(owner, org, other.email, "viewer")
    token = h.mailer.invitation_for(other.email)
    async with h.db.transaction() as session:
        session.add(
            Member(
                organization_id=UUID(org),
                user_id=UUID(other.id),
                role="owner",
                created_at=h.clock(),
            )
        )
    assert (await accept(h, other, token)).status_code == 409
    assert await owners(h, org) == 2
    await h.call(
        owner, "POST", f"/v1/organizations/{org}/invitations", 409,
        json={"email": other.email, "role": "viewer"},
    )


async def test_invitation_limits(make_harness):
    h = await make_harness(
        max_pending_invitations=2,
        invitations_per_organization=Limit(4, timedelta(hours=1)),
    )
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    outsider = await h.signup("outsider@example.com")
    url = f"/v1/organizations/{org}/invitations"
    for n in range(6):  # outsiders consume nothing
        await h.call(outsider, "POST", url, 404, json={"email": f"x{n}@example.com"})
    await h.invite(owner, org, "i1@example.com", "member")
    await h.invite(owner, org, "i2@example.com", "member")
    await h.call(owner, "POST", url, 409, json={"email": "i3@example.com"})
    await h.invite(owner, org, "i2@example.com", "viewer")
    await h.call(owner, "POST", url, 429, json={"email": "i2@example.com"})


async def test_organization_limit_holds_under_concurrency(make_harness):
    one = await make_harness(max_organizations_per_user=3)
    two = await make_harness(max_organizations_per_user=3)
    owner = await one.signup("owner@example.com")
    responses = await asyncio.gather(
        *(
            h.client.post("/v1/organizations", headers=owner.auth, json={"name": "o"})
            for h in (one, two)
            for _ in range(4)
        )
    )
    assert sorted(r.status_code for r in responses) == [201] * 3 + [409] * 5


async def test_security_sensitive_actions_are_audited(h):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    member = await h.join(owner, org, "member@example.com", "member")
    await h.call(
        owner, "PATCH", f"/v1/organizations/{org}/members/{member.id}", 200,
        json={"role": "admin"},
    )
    project = await h.project(owner, org)
    key = await h.api_key(owner, project)
    base = f"/v1/projects/{project}"
    await h.call(owner, "POST", f"{base}/environments", 201, json={"name": "prod"})
    await h.call(owner, "POST", f"{base}/field-mappings", 201, json={})
    await h.call(owner, "PUT", f"{base}/retention", 200, json={"retention_days": 1})
    await h.call(owner, "DELETE", f"/v1/api-keys/{key['id']}", 204)
    await h.call(owner, "DELETE", f"/v1/api-keys/{key['id']}", 204)  # idempotent
    await h.call(owner, "DELETE", f"/v1/organizations/{org}/members/{member.id}", 204)
    await h.call(owner, "DELETE", base, 202)
    await h.call(owner, "DELETE", base, 202)
    assert await h.audit_actions(owner, org) == [
        "organization.created",
        "invitation.created",
        "invitation.accepted",
        "member.role_changed",
        "project.created",
        "api_key.created",
        "environment.created",
        "mapping.created",
        "retention.updated",
        "api_key.revoked",
        "member.removed",
        "project.deletion_requested",
    ]
    page = await h.call(owner, "GET", f"/v1/organizations/{org}/audit-events?limit=5", 200)
    older = await h.call(
        owner, "GET",
        f"/v1/organizations/{org}/audit-events?limit=200&before={page['next_before']}", 200,
    )
    assert len(page["data"]) == 5 and len(older["data"]) == 7
    assert {e["id"] for e in page["data"]}.isdisjoint(e["id"] for e in older["data"])
    assert key["key"] not in str(page) + str(older)
    assert all(e["request_id"].startswith("req_") for e in page["data"])


async def test_action_and_audit_record_commit_together_or_not_at_all(h):
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    member = await h.join(owner, org, "member@example.com", "member")
    project = await h.project(owner, org)
    key = await h.api_key(owner, project)
    async with h.db.transaction() as session:
        await session.execute(
            text(
                "CREATE TRIGGER audit_down BEFORE INSERT ON audit_events "
                "BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END"
            )
        )

    async def state():
        async with h.db.read() as session:
            return [
                sorted(repr(tuple(r)) for r in await session.execute(text(f"SELECT * FROM {t}")))
                for t in (
                    "organizations", "organization_members", "projects", "api_keys",
                    "field_mappings", "invitations", "environments",
                )
            ]

    before = await state()
    base = f"/v1/projects/{project}"
    attempts = [
        ("POST", "/v1/organizations", {"name": "n"}),
        ("PATCH", f"/v1/organizations/{org}/members/{member.id}", {"role": "admin"}),
        ("DELETE", f"/v1/organizations/{org}/members/{member.id}", None),
        ("POST", f"/v1/organizations/{org}/invitations", {"email": "z@example.com"}),
        ("POST", "/v1/projects", {"organization_id": org, "name": "n"}),
        ("POST", f"{base}/api-keys", {"name": "n"}),
        ("DELETE", f"/v1/api-keys/{key['id']}", None),
        ("POST", f"{base}/field-mappings", {}),
        ("PUT", f"{base}/retention", {"retention_days": 1}),
        ("POST", f"{base}/environments", {"name": "n"}),
        ("DELETE", base, None),
    ]
    mails = len(h.mailer.invitations)
    for method, url, body in attempts:
        response = await h.client.request(
            method, url, headers=owner.auth, **({"json": body} if body is not None else {})
        )
        assert response.status_code >= 400, (method, url, response.text)
        assert "audit unavailable" not in response.text
    assert await state() == before
    assert len(h.mailer.invitations) == mails


async def test_organization_rows_start_on_the_free_plan_and_names_are_validated(h):
    owner = await h.signup("owner@example.com")
    for bad in ["", "   ", "x" * 101, "a\nb", "a\x00b"]:
        await h.call(owner, "POST", "/v1/organizations", 422, json={"name": bad})
    await h.call(owner, "POST", "/v1/organizations", 422, json={"name": "n", "plan_id": "enterprise"})
    org = await h.organization(owner, "  Padded  ")
    body = await h.call(owner, "GET", f"/v1/organizations/{org}", 200)
    assert (body["name"], body["plan_id"]) == ("Padded", "free")
    await h.call(
        owner, "PATCH", f"/v1/organizations/{org}", 422, json={"plan_id": "enterprise"}
    )
    async with h.db.read() as session:
        assert (await session.scalars(select(Organization.plan_id))).all() == ["free"]
        assert (await session.scalars(select(Project))).all() == []
