import asyncio
import base64
from datetime import timedelta

import pytest
from sqlalchemy import select

from logsphere.control_plane import totp
from logsphere.control_plane.context import Limit
from logsphere.control_plane.tables import MfaChallenge, RecoveryCode, UserMfa


PASSWORD = "correct horse battery"
SHA1 = b"12345678901234567890"
SHA256 = b"12345678901234567890123456789012"
SHA512 = b"1234567890123456789012345678901234567890123456789012345678901234"
RFC_VECTORS = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


@pytest.mark.parametrize("when,sha1,sha256,sha512", RFC_VECTORS)
def test_rfc_6238_vectors(when, sha1, sha256, sha512):
    assert totp.totp(SHA1, when, digits=8) == sha1
    assert totp.totp(SHA256, when, digits=8, algorithm="sha256") == sha256
    assert totp.totp(SHA512, when, digits=8, algorithm="sha512") == sha512


def test_rfc_4226_hotp_vectors():
    expected = ["755224", "287082", "359152", "969429", "338314",
                "254676", "287922", "162583", "399871", "520489"]
    assert [totp.hotp(SHA1, i) for i in range(10)] == expected


def test_window_is_one_step_either_side_and_replay_is_refused():
    secret, now = SHA1, 1_700_000_000
    step = totp.time_step(now)
    code = lambda s: totp.hotp(secret, s)  # noqa: E731
    assert totp.match_step(secret, code(step), now) == step
    assert totp.match_step(secret, code(step - 1), now) == step - 1
    assert totp.match_step(secret, code(step + 1), now) == step + 1
    assert totp.match_step(secret, code(step - 2), now) is None
    assert totp.match_step(secret, code(step + 2), now) is None
    assert totp.match_step(secret, code(step), now, after_step=step) is None
    assert totp.match_step(secret, code(step - 1), now, after_step=step) is None
    for bad in ("12345", "1234567", "abcdef", "", "12 456"):
        assert totp.match_step(secret, bad, now) is None


def test_provisioning_uri():
    uri = totp.provisioning_uri(SHA1, "a+b@example.com", "Log Sphere")
    assert uri.startswith("otpauth://totp/Log%20Sphere:a%2Bb%40example.com?secret=")
    assert totp.encode_secret(SHA1) in uri and "issuer=Log%20Sphere" in uri


# ---- over HTTP ---------------------------------------------------------------------


class Authenticator:
    def __init__(self, h, secret: str):
        self.h = h
        self.secret = base64.b32decode(secret + "=" * (-len(secret) % 8))

    def code(self, offset_steps: int = 0) -> str:
        now = self.h.clock().timestamp() + offset_steps * totp.DEFAULT_STEP_SECONDS
        return totp.totp(self.secret, now)


async def enable(h, account) -> tuple[Authenticator, list[str]]:
    started = await h.call(account, "POST", "/v1/auth/mfa/enroll", 200)
    device = Authenticator(h, started["secret"])
    confirmed = await h.call(
        account, "POST", "/v1/auth/mfa/confirm", 200, json={"code": device.code()}
    )
    return device, confirmed["recovery_codes"]


async def password_step(h, email="user@example.com"):
    return await h.call(
        None, "POST", "/v1/auth/login", 200, json={"email": email, "password": PASSWORD}
    )


async def second_step(h, challenge, code, expect=200):
    return await h.call(
        None, "POST", "/v1/auth/mfa/verify", expect,
        json={"challenge_token": challenge, "code": code},
    )


@pytest.fixture
async def user(h):
    return await h.signup("user@example.com")


async def test_enrollment_needs_a_confirmed_code_before_it_protects_login(h, user):
    started = await h.call(user, "POST", "/v1/auth/mfa/enroll", 200)
    assert started["otpauth_uri"].startswith("otpauth://totp/")
    status = await h.call(user, "GET", "/v1/auth/mfa", 200)
    assert status["enabled"] is False and status["enrollment_pending"] is True
    assert "access_token" in await password_step(h)  # not protected yet
    device = Authenticator(h, started["secret"])
    await h.call(user, "POST", "/v1/auth/mfa/confirm", 400, json={"code": "000000"})
    confirmed = await h.call(user, "POST", "/v1/auth/mfa/confirm", 200, json={"code": device.code()})
    assert len(confirmed["recovery_codes"]) == 10
    assert (await h.call(user, "GET", "/v1/users/me", 200))["mfa_enabled"] is True
    await h.call(user, "POST", "/v1/auth/mfa/enroll", 409)
    actions = await security_actions(h, user)
    assert {"mfa.enrollment_started", "mfa.confirm_failed", "mfa.enabled"} <= set(actions)


async def security_actions(h, account):
    body = await h.call(account, "GET", "/v1/users/me/security-events?limit=200", 200)
    return [e["action"] for e in body["data"]]


async def test_secret_is_stored_encrypted_and_codes_hashed(h, user):
    device, codes = await enable(h, user)
    async with h.db.read() as session:
        row = await session.scalar(select(UserMfa))
        stored = [r.code_hash for r in await session.scalars(select(RecoveryCode))]
    assert totp.encode_secret(device.secret) not in row.secret_encrypted
    assert device.secret not in row.secret_encrypted.encode()
    assert h.ctx.secret_box.decrypt(row.secret_encrypted) == device.secret
    assert len(stored) == 10
    for code in codes:
        assert code not in stored and code.replace("-", "") not in stored


async def test_two_step_login_with_totp(h, user):
    device, codes = await enable(h, user)
    first = await password_step(h)
    assert first["mfa_required"] is True and "access_token" not in first
    # (the current step was used to confirm enrollment, so the next one is the fresh code)
    tokens = await second_step(h, first["challenge_token"], device.code(1))
    me = await h.call(None, "GET", "/v1/users/me", 200, headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert me["email"] == "user@example.com"
    # The challenge is single use.
    await second_step(h, first["challenge_token"], codes[0], 401)


async def test_a_used_code_cannot_be_replayed(h, user):
    device, _ = await enable(h, user)
    code = device.code(1)  # a later step than the one used to confirm
    first = await password_step(h)
    await second_step(h, first["challenge_token"], code)
    second = await password_step(h)
    await second_step(h, second["challenge_token"], code, 401)
    await second_step(h, (await password_step(h))["challenge_token"], device.code(-1), 401)


async def test_wrong_codes_use_up_the_challenge(make_harness):
    h = await make_harness(mfa_challenge_max_attempts=3)
    user = await h.signup("user@example.com")
    device, _ = await enable(h, user)
    challenge = (await password_step(h))["challenge_token"]
    for _ in range(3):
        await second_step(h, challenge, "000000", 401)
    await second_step(h, challenge, device.code(1), 401)  # even the right code is too late
    events = await security_actions(h, user)
    assert events.count("mfa.verification_failed") == 4


async def test_challenge_expires_and_is_bound_to_its_secret(h, user):
    device, _ = await enable(h, user)
    challenge = (await password_step(h))["challenge_token"]
    await second_step(h, challenge[:-1] + ("A" if challenge[-1] != "A" else "B"), device.code(1), 401)
    await second_step(h, "ls_mgmt_c_bad", device.code(1), 401)
    h.clock.advance(minutes=6)
    await second_step(h, challenge, device.code(), 401)


async def test_recovery_codes_are_single_use(h, user):
    device, codes = await enable(h, user)
    first = await password_step(h)
    await second_step(h, first["challenge_token"], codes[0])
    again = await password_step(h)
    await second_step(h, again["challenge_token"], codes[0], 401)
    other = await password_step(h)
    await second_step(h, other["challenge_token"], codes[1].replace("-", "").upper())
    assert (await h.call(user, "GET", "/v1/auth/mfa", 200))["recovery_codes_remaining"] == 8
    assert "mfa.recovery_code_used" in await security_actions(h, user)


async def test_disable_needs_a_current_code(h, user):
    device, codes = await enable(h, user)
    await h.call(user, "POST", "/v1/auth/mfa/disable", 400, json={"code": "000000"})
    await h.call(user, "POST", "/v1/auth/mfa/disable", 400, json={"code": device.code(-1)})
    await h.call(user, "POST", "/v1/auth/mfa/disable", 204, json={"code": device.code(1)})
    assert "access_token" in await password_step(h)
    async with h.db.read() as session:
        assert (await session.scalars(select(RecoveryCode))).all() == []
    actions = await security_actions(h, user)
    assert "mfa.disabled" in actions and "mfa.disable_failed" in actions
    await h.call(user, "POST", "/v1/auth/mfa/disable", 409, json={"code": "000000"})


async def test_regenerating_recovery_codes_retires_the_old_ones(h, user):
    device, old = await enable(h, user)
    await h.call(user, "POST", "/v1/auth/mfa/recovery-codes", 400, json={"code": "000000"})
    fresh = await h.call(
        user, "POST", "/v1/auth/mfa/recovery-codes", 200, json={"code": device.code(1)}
    )
    assert not set(fresh["recovery_codes"]) & set(old)
    await second_step(h, (await password_step(h))["challenge_token"], old[0], 401)
    await second_step(h, (await password_step(h))["challenge_token"], fresh["recovery_codes"][0])


async def test_attempts_are_limited_across_instances(make_harness):
    limit = Limit(4, timedelta(minutes=15))
    a = await make_harness(mfa_attempts_per_user=limit)
    b = await make_harness(mfa_attempts_per_user=limit, mfa_challenge_max_attempts=100)
    user = await a.signup("user@example.com")
    device, _ = await enable(a, user)
    challenge = (await password_step(a))["challenge_token"]
    statuses = []
    for harness in (a, b, a, b, a, b):
        response = await harness.client.post(
            "/v1/auth/mfa/verify", json={"challenge_token": challenge, "code": "000000"}
        )
        statuses.append(response.status_code)
    # Confirming enrollment took one of the four attempts (one bucket per user).
    assert statuses == [401, 401, 401, 429, 429, 429]
    # The right code is refused while throttled: guessing gets no further.
    response = await a.client.post(
        "/v1/auth/mfa/verify", json={"challenge_token": challenge, "code": device.code(1)}
    )
    assert response.status_code == 429


async def test_concurrent_use_of_one_code_succeeds_once(make_harness):
    a, b = await make_harness(), await make_harness()
    user = await a.signup("user@example.com")
    device, _ = await enable(a, user)
    code = device.code(1)
    challenges = [(await password_step(a))["challenge_token"] for _ in range(1)]
    # Several challenges (one per login) racing with the same code.
    challenges += [(await password_step(b))["challenge_token"] for _ in range(5)]
    results = await asyncio.gather(
        *(
            (a if i % 2 else b).client.post(
                "/v1/auth/mfa/verify", json={"challenge_token": c, "code": code}
            )
            for i, c in enumerate(challenges)
        )
    )
    assert sorted(r.status_code for r in results).count(200) == 1


async def test_concurrent_use_of_one_challenge_succeeds_once(make_harness):
    a, b = await make_harness(), await make_harness()
    user = await a.signup("user@example.com")
    device, codes = await enable(a, user)
    challenge = (await password_step(a))["challenge_token"]
    results = await asyncio.gather(
        *(
            (a if i % 2 else b).client.post(
                "/v1/auth/mfa/verify", json={"challenge_token": challenge, "code": codes[i]}
            )
            for i in range(6)
        )
    )
    assert sorted(r.status_code for r in results).count(200) == 1


async def test_unreadable_secret_fails_closed(h, user, monkeypatch):
    device, _ = await enable(h, user)
    challenge = (await password_step(h))["challenge_token"]
    monkeypatch.setattr(h.ctx.secret_box, "decrypt", lambda token: None)
    await second_step(h, challenge, device.code(1), 401)


async def test_failed_logins_are_audited_for_known_and_unknown_addresses(h, user):
    for email in ("user@example.com", "nobody@example.com"):
        await h.call(None, "POST", "/v1/auth/login", 401, json={"email": email, "password": "wrong password"})
    actions = await security_actions(h, user)
    assert actions.count("user.login_failed") == 1
    async with h.db.read() as session:
        from logsphere.control_plane.tables import AuditEvent

        rows = (await session.scalars(select(AuditEvent).where(AuditEvent.action == "user.login_failed"))).all()
    assert len(rows) == 2  # the unknown address costs the same work and leaves no address
    assert "nobody" not in str(
        [(r.target_id, r.details, r.actor_id) for r in rows]
    )


async def test_admins_must_enroll_when_required(make_harness):
    h = await make_harness(require_mfa_for_admins=True)
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)  # becomes owner without MFA
    await h.call(owner, "GET", f"/v1/organizations/{org}", 403)
    await h.call(owner, "GET", "/v1/users/me", 200)
    device, _ = await enable(h, owner)
    await h.call(owner, "GET", f"/v1/organizations/{org}", 200)


async def test_required_mfa_spares_plain_members(make_harness):
    h = await make_harness(require_mfa_for_admins=False)
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)
    await h.call(owner, "GET", f"/v1/organizations/{org}", 200)  # option off: no gate
    h2 = await make_harness(require_mfa_for_admins=True)
    viewer = await h2.signup("viewer@example.com")
    await h.invite(owner, org, "viewer@example.com", "viewer")
    await h2.call(
        viewer, "POST", "/v1/invitations/accept", 200,
        json={"token": h.mailer.invitation_for("viewer@example.com")},
    )
    await h2.call(viewer, "GET", f"/v1/organizations/{org}", 200)  # a viewer needs no MFA


async def test_enabling_keeps_this_session_and_ends_the_others_and_disabling_revokes_tokens(h):
    await h.register("user@example.com")
    other = await h.login("user@example.com")
    current = await h.login("user@example.com")
    org = await h.organization(current)
    token = (await h.call(current, "POST", "/v1/personal-access-tokens", 201,
                          json={"name": "ci", "organization_id": org}))["token"]
    device, _ = await enable(h, current)
    await h.call(current, "GET", "/v1/users/me", 200)
    await h.call(other, "GET", "/v1/users/me", 401)
    auth = {"Authorization": f"Bearer {token}"}
    await h.call(None, "GET", "/v1/organizations", 200, headers=auth)
    await h.call(current, "POST", "/v1/auth/mfa/disable", 204, json={"code": device.code(1)})
    await h.call(None, "GET", "/v1/organizations", 401, headers=auth)
