"""Round 2 review of the new control-plane auth surface. All tests here FAIL today."""

from __future__ import annotations

import base64
import time

from logsphere.control_plane import totp
from tests.control_plane.conftest import PASSWORD, clock, mailer, make_harness  # noqa: F401  (fixtures)

NEW_PASSWORD = "another horse battery"


async def test_registering_a_known_address_cannot_be_used_to_mail_bomb_its_owner(make_harness, mailer):
    """register throttles per client address only. Registering an existing address mails the owner
    ('someone tried to create an account') every time, so a spread of addresses, or one address
    behind a shared proxy that is allowed 20 per hour, floods the victim's inbox. forgot-password
    has a per-email limit (5/h); register does not."""
    h = await make_harness()
    await h.register("victim@example.com")
    for n in range(40):
        client = h.client_from(f"10.1.{n}.7")
        answer = await client.post(
            "/v1/auth/register", json={"email": "victim@example.com", "password": PASSWORD}
        )
        assert answer.status_code == 202
    assert len(h.mailer.existing) <= 5, f"{len(h.mailer.existing)} mails to one address"


async def test_password_reset_revokes_personal_access_tokens(make_harness, mailer):
    """The reset route says it 'signs the user out everywhere', but personal access tokens are
    credentials too. A token minted by an intruder survives the victim's password reset."""
    h = await make_harness()
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    pat = (
        await h.call(owner, "POST", "/v1/personal-access-tokens", 201,
                     json={"name": "ci", "organization_id": org, "role_cap": "viewer"})
    )["token"]
    await h.call(None, "POST", "/v1/auth/forgot-password", 202, json={"email": "owner@example.com"})
    _email, token = h.mailer.resets[-1]
    await h.call(None, "POST", "/v1/auth/reset-password", 204,
                 json={"token": token, "password": NEW_PASSWORD})
    answer = await h.client.get("/v1/organizations", headers={"Authorization": f"Bearer {pat}"})
    assert answer.status_code == 401, answer.text


async def test_enabling_mfa_ends_the_other_sessions(make_harness, mailer):
    """Someone who already holds a session (stolen refresh token, shared browser) keeps full access
    after the victim turns MFA on, because confirm() leaves every other session alone."""
    h = await make_harness()
    await h.register("user@example.com")
    thief = await h.login("user@example.com")
    owner = await h.login("user@example.com")
    secret = (await h.call(owner, "POST", "/v1/auth/mfa/enroll", 200))["secret"]
    raw = base64.b32decode(secret + "=" * (-len(secret) % 8))
    await h.call(owner, "POST", "/v1/auth/mfa/confirm", 200,
                 json={"code": totp.totp(raw, time.time())})
    answer = await h.client.get("/v1/users/me", headers=thief.auth)
    assert answer.status_code == 401, "an old session still works after MFA was enabled"
