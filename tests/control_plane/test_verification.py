import pytest
from sqlalchemy import select

from logsphere.control_plane.tables import AuditEvent, EmailVerificationToken, User

EMAIL = "user@example.com"


@pytest.fixture
async def strict(make_harness):
    return await make_harness(require_email_verification=True)


async def verify(h, token, expect=204):
    return await h.call(None, "POST", "/v1/auth/verify-email", expect, json={"token": token})


async def test_default_is_off_and_nothing_is_mailed(h):
    account = await h.signup(EMAIL)
    await h.organization(account)
    assert h.mailer.verifications == []
    assert (await h.call(account, "GET", "/v1/users/me", 200))["email_verified"] is False


async def test_unverified_users_cannot_create_organizations_or_invite(strict):
    h = strict
    await h.register(EMAIL)
    assert [e for e, _ in h.mailer.verifications] == [EMAIL]
    account = await h.login(EMAIL)
    await h.call(account, "POST", "/v1/organizations", 403, json={"name": "Org"})
    body = await h.client.post(
        "/v1/organizations", json={"name": "Org"}, headers=account.auth
    )
    assert body.json()["error"]["code"] == "EMAIL_NOT_VERIFIED"
    await verify(h, h.mailer.verifications[-1][1])
    assert (await h.call(account, "GET", "/v1/users/me", 200))["email_verified"] is True
    org = await h.organization(account)
    # A member who accepted an invitation but never verified cannot invite.
    admin = await h.signup("admin@example.com")
    await h.invite(account, org, "admin@example.com", "admin")
    await h.call(
        admin, "POST", "/v1/invitations/accept", 200,
        json={"token": h.mailer.invitation_for("admin@example.com")},
    )
    await h.call(
        admin, "POST", f"/v1/organizations/{org}/invitations", 403,
        json={"email": "x@example.com", "role": "member"},
    )
    await h.call(admin, "POST", "/v1/auth/verify-email/request", 202)
    await verify(h, h.mailer.verifications[-1][1])
    await h.call(
        admin, "POST", f"/v1/organizations/{org}/invitations", 201,
        json={"email": "x@example.com", "role": "member"},
    )


async def test_token_is_single_use_expires_and_only_the_newest_works(strict):
    h = strict
    await h.register(EMAIL)
    account = await h.login(EMAIL)
    first = h.mailer.verifications[-1][1]
    await h.call(account, "POST", "/v1/auth/verify-email/request", 202)
    second = h.mailer.verifications[-1][1]
    assert first != second
    await verify(h, first, 400)
    h.clock.advance(days=3)
    await verify(h, second, 400)
    h.clock.advance(days=-3)
    await verify(h, second)
    await verify(h, second, 400)
    # Verified: a new request mails nothing.
    count = len(h.mailer.verifications)
    body = await h.call(account, "POST", "/v1/auth/verify-email/request", 202)
    assert body["verified"] is True and len(h.mailer.verifications) == count
    assert "user.email_verified" in [
        e["action"] for e in (await h.call(account, "GET", "/v1/users/me/security-events", 200))["data"]
    ]


async def test_garbage_and_foreign_tokens_are_refused(strict):
    h = strict
    await h.register(EMAIL)
    token = h.mailer.verifications[-1][1]
    for bad in ("x", "ls_mgmt_v_" + "0" * 32 + "_" + "A" * 43, token[:-1] + ("A" if token[-1] != "A" else "B"),
                token.replace("ls_mgmt_v_", "ls_mgmt_p_")):
        await verify(h, bad, 400)
    async with h.db.read() as session:
        assert (await session.scalar(select(User))).verified_at is None


async def test_registering_a_known_address_mails_no_verification(strict):
    h = strict
    await h.register(EMAIL)
    count = len(h.mailer.verifications)
    await h.register(EMAIL)
    assert len(h.mailer.verifications) == count and h.mailer.existing == [EMAIL]


async def test_token_is_stored_only_as_a_hash(strict):
    h = strict
    await h.register(EMAIL)
    token = h.mailer.verifications[-1][1]
    async with h.db.read() as session:
        row = await session.scalar(select(EmailVerificationToken))
    assert row.token_hash == h.ctx.secrets.digest("email_verification", token)
    assert token.rsplit("_", 1)[-1] not in row.token_hash


async def test_saved_query_creation_is_audited_without_its_content(h):
    owner = await h.signup(EMAIL)
    org = await h.organization(owner)
    project = await h.project(owner, org)
    await h.call(
        owner, "POST", "/v1/queries", 201,
        json={"project_id": project, "name": "q", "query": {"search_text": "customer-secret-text"}},
    )
    assert "saved_query.created" in await h.audit_actions(owner, org)
    async with h.db.read() as session:
        rows = (await session.scalars(select(AuditEvent))).all()
    assert "customer-secret-text" not in str([(r.details, r.target_id) for r in rows])
