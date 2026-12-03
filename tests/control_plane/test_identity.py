import asyncio
import io
import json
import logging
import threading
from datetime import timedelta
from pathlib import Path

import pytest
import structlog
from sqlalchemy import func, select
from sqlalchemy.engine import make_url

from logsphere.common.logging import configure_logging
from logsphere.control_plane.context import Limit
from logsphere.control_plane.security import PasswordService
from logsphere.control_plane.tables import AuditEvent, AuthThrottle, User, UserSession

PASSWORD = "correct horse battery"
NEW_PASSWORD = "an entirely new password"
EMAIL = "ada@example.com"


def stored_bytes(settings) -> bytes:
    """Everything on disk for the metadata database, including the write-ahead log."""
    path = Path(make_url(settings.database_url).database)
    return b"".join(p.read_bytes() for p in path.parent.glob(path.name + "*"))


async def count(h, entity, *where) -> int:
    async with h.db.read() as session:
        return await session.scalar(select(func.count()).select_from(entity).where(*where))


async def login_status(h, email, password, client=None):
    return await (client or h.client).post(
        "/v1/auth/login", json={"email": email, "password": password}
    )


def without_request_id(response) -> dict:
    body = response.json()
    body.pop("request_id", None)
    return body


async def test_register_login_me_and_nothing_secret_is_stored(h):
    account = await h.signup(EMAIL)
    me = await h.call(account, "GET", "/v1/users/me", 200)
    assert me["email"] == EMAIL and me["organizations"] == []
    assert "password" not in str(me)
    async with h.db.read() as session:
        user = await session.scalar(select(User))
    assert user.password_hash.startswith("$argon2id$")
    data = stored_bytes(h.settings)
    assert EMAIL.encode() in data  # the control: the scan really sees stored values
    for secret in (PASSWORD, account.access, account.refresh, account.access.rsplit("_", 1)[-1]):
        assert secret.encode() not in data


async def test_register_does_not_reveal_existing_accounts(h):
    body = {"email": EMAIL, "password": PASSWORD}
    first = await h.client.post("/v1/auth/register", json=body)
    again = await h.client.post(
        "/v1/auth/register", json={"email": EMAIL.upper(), "password": NEW_PASSWORD}
    )
    assert first.status_code == again.status_code == 202
    assert first.json() == again.json()
    assert h.mailer.existing == [EMAIL]
    assert await count(h, User) == 1
    # The second request did not change the password.
    assert (await login_status(h, EMAIL, PASSWORD)).status_code == 200
    assert (await login_status(h, EMAIL, NEW_PASSWORD)).status_code == 401


async def test_concurrent_registration_across_instances_creates_one_user(make_harness):
    one, two = await make_harness(), await make_harness()
    body = {"email": EMAIL, "password": PASSWORD}
    responses = await asyncio.gather(
        *(h.client.post("/v1/auth/register", json=body) for h in (one, two) for _ in range(4))
    )
    assert [r.status_code for r in responses] == [202] * 8
    assert await count(one, User) == 1
    assert await count(one, AuditEvent, AuditEvent.action == "user.registered") == 1


@pytest.mark.parametrize(
    "body",
    [
        {"email": "not-an-email", "password": PASSWORD},
        {"email": EMAIL, "password": "short-pw"},
        {"email": EMAIL, "password": "x" * 129},
        {"email": EMAIL, "password": "\ud800" * 12},
        {"email": EMAIL, "password": PASSWORD, "role": "owner"},
        {"email": EMAIL},
    ],
)
async def test_invalid_registration_is_rejected_without_echoing_input(h, body):
    response = await h.client.post(
        "/v1/auth/register",
        content=json.dumps(body),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 422
    assert PASSWORD not in response.text and "x" * 40 not in response.text
    assert await count(h, User) == 0


async def test_login_failure_is_uniform_and_does_the_same_hashing(h, monkeypatch):
    await h.register(EMAIL)
    runs = []
    original = h.ctx.passwords._verify

    def spy(stored, password):
        runs.append(stored.split("$")[:4])
        return original(stored, password)

    monkeypatch.setattr(h.ctx.passwords, "_verify", spy)
    wrong = await login_status(h, EMAIL, "wrong password!")
    unknown = await login_status(h, "nobody@example.com", "wrong password!")
    assert wrong.status_code == unknown.status_code == 401
    assert without_request_id(wrong) == without_request_id(unknown)
    # One verification each, with identical argon2 parameters.
    assert len(runs) == 2 and runs[0] == runs[1]


async def test_login_attempts_are_bounded_even_when_concurrent(make_harness):
    limits = {"login_per_client_and_email": Limit(5, timedelta(minutes=15))}
    one, two = await make_harness(**limits), await make_harness(**limits)
    await one.register(EMAIL)
    for email in (EMAIL, "nobody@example.com"):
        responses = await asyncio.gather(
            *(login_status(h, email, "wrong password!") for h in (one, two) for _ in range(10))
        )
        statuses = sorted(r.status_code for r in responses)
        # Known and unknown addresses are limited identically.
        assert statuses == [401] * 5 + [429] * 15
    refused = await login_status(one, EMAIL, PASSWORD)
    assert refused.status_code == 429 and int(refused.headers["retry-after"]) > 0
    # Another client is not locked out by this one.
    assert (await login_status(one, EMAIL, PASSWORD, one.client_from("10.0.0.9"))).status_code == 200


async def test_login_limit_window_expires_and_success_resets_it(make_harness, clock):
    h = await make_harness(login_per_client_and_email=Limit(3, timedelta(minutes=10)))
    await h.register(EMAIL)
    for _ in range(2):
        assert (await login_status(h, EMAIL, "wrong password!")).status_code == 401
    assert (await login_status(h, EMAIL, PASSWORD)).status_code == 200
    for _ in range(3):
        assert (await login_status(h, EMAIL, "wrong password!")).status_code == 401
    assert (await login_status(h, EMAIL, PASSWORD)).status_code == 429
    clock.advance(minutes=11)
    assert (await login_status(h, EMAIL, PASSWORD)).status_code == 200


async def test_per_email_limit_covers_many_addresses_and_stores_no_identifiers(make_harness):
    h = await make_harness(login_per_email=Limit(4, timedelta(minutes=10)))
    await h.register(EMAIL)
    statuses = [
        (await login_status(h, EMAIL, "wrong password!", h.client_from(f"10.0.0.{n}"))).status_code
        for n in range(6)
    ]
    assert statuses == [401] * 4 + [429] * 2
    async with h.db.read() as session:
        keys = (await session.scalars(select(AuthThrottle.key))).all()
    assert keys and all(EMAIL not in k and "10.0.0" not in k for k in keys)


async def test_per_client_limit_covers_many_emails(make_harness):
    h = await make_harness(login_per_client=Limit(3, timedelta(minutes=10)))
    statuses = [
        (await login_status(h, f"u{n}@example.com", "wrong password!")).status_code for n in range(5)
    ]
    assert statuses == [401] * 3 + [429] * 2


async def test_refresh_rotates_and_invalidates_previous_tokens(h):
    account = await h.signup(EMAIL)
    rotated = await h.call(
        None, "POST", "/v1/auth/refresh", 200, json={"refresh_token": account.refresh}
    )
    assert rotated["refresh_token"] != account.refresh
    await h.call(account, "GET", "/v1/users/me", 401)
    account.access = rotated["access_token"]
    await h.call(account, "GET", "/v1/users/me", 200)


async def test_refresh_reuse_revokes_the_whole_session_only(h):
    account = await h.signup(EMAIL)
    other = await h.login(EMAIL)
    rotated = await h.call(
        None, "POST", "/v1/auth/refresh", 200, json={"refresh_token": account.refresh}
    )
    await h.call(None, "POST", "/v1/auth/refresh", 401, json={"refresh_token": account.refresh})
    # The legitimately rotated tokens die with the family.
    await h.call(
        None, "POST", "/v1/auth/refresh", 401, json={"refresh_token": rotated["refresh_token"]}
    )
    account.access = rotated["access_token"]
    await h.call(account, "GET", "/v1/users/me", 401)
    await h.call(other, "GET", "/v1/users/me", 200)
    assert await count(h, AuditEvent, AuditEvent.action == "session.refresh_reuse_detected") == 1


async def test_concurrent_refresh_of_one_token_across_instances(make_harness):
    one, two = await make_harness(), await make_harness()
    account = await one.signup(EMAIL)
    responses = await asyncio.gather(
        *(
            h.client.post("/v1/auth/refresh", json={"refresh_token": account.refresh})
            for h in (one, two)
            for _ in range(4)
        )
    )
    assert sorted(r.status_code for r in responses) == [200] + [401] * 7
    winner = next(r.json() for r in responses if r.status_code == 200)
    response = await one.client.post(
        "/v1/auth/refresh", json={"refresh_token": winner["refresh_token"]}
    )
    assert response.status_code == 401  # reuse was detected, the family is revoked


async def test_forged_refresh_token_with_a_real_id_revokes_nothing(h):
    account = await h.signup(EMAIL)
    await h.call(None, "POST", "/v1/auth/refresh", 200, json={"refresh_token": account.refresh})
    forged = account.refresh.rsplit("_", 1)[0][: len("ls_mgmt_r_") + 32] + "_" + "A" * 43
    account2 = await h.login(EMAIL)
    forged2 = account2.refresh[: len("ls_mgmt_r_") + 32] + "_" + "A" * 43
    for token in (forged, forged2, "garbage", account2.access):
        await h.call(None, "POST", "/v1/auth/refresh", 401, json={"refresh_token": token})
    await h.call(None, "POST", "/v1/auth/refresh", 200, json={"refresh_token": account2.refresh})


async def test_access_token_and_session_expire(h, clock):
    account = await h.signup(EMAIL)
    clock.advance(minutes=16)
    await h.call(account, "GET", "/v1/users/me", 401)
    rotated = await h.call(
        None, "POST", "/v1/auth/refresh", 200, json={"refresh_token": account.refresh}
    )
    clock.advance(days=31)
    await h.call(
        None, "POST", "/v1/auth/refresh", 401, json={"refresh_token": rotated["refresh_token"]}
    )


async def test_logout_ends_access_and_refresh(h):
    account = await h.signup(EMAIL)
    other = await h.login(EMAIL)
    await h.call(None, "POST", "/v1/auth/logout", 401)
    await h.call(account, "POST", "/v1/auth/logout", 204)
    await h.call(account, "GET", "/v1/users/me", 401)
    await h.call(None, "POST", "/v1/auth/refresh", 401, json={"refresh_token": account.refresh})
    await h.call(other, "GET", "/v1/users/me", 200)
    # With only the refresh token, for clients whose access token expired.
    await h.call(None, "POST", "/v1/auth/logout", 204, json={"refresh_token": other.refresh})
    await h.call(other, "GET", "/v1/users/me", 401)


async def test_sessions_per_user_are_bounded(make_harness):
    h = await make_harness(max_sessions_per_user=3)
    await h.register(EMAIL)
    accounts = [await h.login(EMAIL) for _ in range(5)]
    assert await count(h, UserSession) == 3
    await h.call(accounts[0], "GET", "/v1/users/me", 401)
    await h.call(accounts[-1], "GET", "/v1/users/me", 200)


async def test_sessions_survive_a_restart(make_harness):
    first = await make_harness()
    account = await first.signup(EMAIL)
    await first.db.close()
    second = await make_harness()
    await second.call(account, "GET", "/v1/users/me", 200)


async def forgot(h, email, client=None):
    return await (client or h.client).post("/v1/auth/forgot-password", json={"email": email})


async def reset(h, token, password=NEW_PASSWORD):
    return await h.client.post(
        "/v1/auth/reset-password", json={"token": token, "password": password}
    )


async def test_password_reset_flow_is_single_use_and_signs_out_everywhere(h):
    account = await h.signup(EMAIL)
    known = await forgot(h, EMAIL)
    unknown = await forgot(h, "nobody@example.com")
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    [(to, token)] = h.mailer.resets
    assert to == EMAIL and token not in known.text
    assert token.encode() not in stored_bytes(h.settings)
    assert (await reset(h, token)).status_code == 204
    await h.call(account, "GET", "/v1/users/me", 401)
    await h.call(None, "POST", "/v1/auth/refresh", 401, json={"refresh_token": account.refresh})
    assert (await login_status(h, EMAIL, PASSWORD)).status_code == 401
    assert (await login_status(h, EMAIL, NEW_PASSWORD)).status_code == 200
    again = await reset(h, token, "yet another password")
    assert again.status_code == 400 and again.json()["error"]["code"] == "INVALID_TOKEN"


async def test_concurrent_reset_with_one_token_succeeds_once(make_harness):
    one, two = await make_harness(), await make_harness()
    await one.register(EMAIL)
    await forgot(one, EMAIL)
    token = one.mailer.resets[0][1]
    responses = await asyncio.gather(
        *(reset(h, token, f"password number {n}{i}") for n, h in enumerate((one, two)) for i in range(3))
    )
    assert sorted(r.status_code for r in responses) == [204] + [400] * 5


async def test_reset_token_expiry_replacement_and_forgery(h, clock):
    await h.register(EMAIL)
    await forgot(h, EMAIL)
    await forgot(h, EMAIL)
    old, new = (token for _, token in h.mailer.resets)
    forged = new[: len("ls_mgmt_p_") + 32] + "_" + "B" * 43
    for token in (old, forged, "nonsense"):
        assert (await reset(h, token)).status_code == 400
    clock.advance(minutes=31)
    assert (await reset(h, new)).status_code == 400
    assert (await login_status(h, EMAIL, PASSWORD)).status_code == 200


async def test_forgot_password_is_bounded_per_email_for_known_and_unknown(make_harness):
    h = await make_harness(forgot_per_email=Limit(2, timedelta(hours=1)))
    await h.register(EMAIL)
    for email in (EMAIL, "nobody@example.com"):
        statuses = [(await forgot(h, email)).status_code for _ in range(4)]
        assert statuses == [202, 202, 429, 429]
    assert len(h.mailer.resets) == 2


async def test_login_cannot_outrun_a_password_reset(h, monkeypatch):
    """The old password is verified, then a reset commits before the session is made."""
    await h.register(EMAIL)
    await forgot(h, EMAIL)
    token = h.mailer.resets[0][1]
    original = h.ctx.passwords.verify

    async def verify_then_reset(stored, password):
        result = await original(stored, password)
        assert (await reset(h, token)).status_code == 204
        return result

    monkeypatch.setattr(h.ctx.passwords, "verify", verify_then_reset)
    response = await login_status(h, EMAIL, PASSWORD)
    assert response.status_code == 401
    assert await count(h, UserSession, UserSession.revoked_at.is_(None)) == 0


async def test_tokens_never_reach_logs_even_when_mail_fails(h, monkeypatch):
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    stream = io.StringIO()
    configure_logging("control-plane", level="DEBUG", stream=stream)
    try:
        account = await h.signup(EMAIL)
        seen = []

        async def broken(email, token):
            seen.append(token)
            raise RuntimeError(f"smtp rejected {token}")

        monkeypatch.setattr(h.mailer, "send_password_reset", broken)
        assert (await forgot(h, EMAIL)).status_code == 202
        assert seen
        assert (await reset(h, seen[0])).status_code == 204
        output = stream.getvalue()
    finally:
        root.handlers, root.level = saved_handlers, saved_level
        structlog.reset_defaults()
    assert "mail_job_failed" in output
    for secret in (seen[0], seen[0].rsplit("_", 1)[-1], PASSWORD, NEW_PASSWORD,
                   account.access, account.refresh):
        assert secret not in output


async def test_slow_mailer_is_cut_off(make_harness, monkeypatch):
    h = await make_harness(mail_timeout_seconds=0.05)
    await h.register(EMAIL)
    cancelled = asyncio.Event()

    async def hang(email, token):
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    monkeypatch.setattr(h.mailer, "send_password_reset", hang)
    assert (await forgot(h, EMAIL)).status_code == 202
    assert cancelled.is_set()


async def test_a_cancelled_unknown_login_does_not_break_later_ones():
    """The shared dummy hash must survive the cancellation of a request waiting for it."""
    service = PasswordService(time_cost=1, memory_cost=1024, parallelism=1, workers=1)
    release = threading.Event()
    try:
        # Occupy the only worker so a freshly queued dummy hash cannot start yet.
        busy = service._executor.submit(release.wait, 10)
        service._dummy = service._executor.submit(service._hasher.hash, "dummy")
        waiting = asyncio.create_task(service.verify(None, "password"))
        await asyncio.sleep(0)
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        release.set()
        assert await service.verify(None, "password") is False
        assert busy.result(timeout=10) is True
    finally:
        release.set()
        service.close()


async def test_password_reset_lifts_the_callers_own_lockout(make_harness):
    h = await make_harness(login_per_client_and_email=Limit(2, timedelta(minutes=10)))
    await h.register(EMAIL)
    for _ in range(2):
        await login_status(h, EMAIL, "wrong password!")
    assert (await login_status(h, EMAIL, PASSWORD)).status_code == 429
    await forgot(h, EMAIL)
    assert (await reset(h, h.mailer.resets[0][1])).status_code == 204
    assert (await login_status(h, EMAIL, NEW_PASSWORD)).status_code == 200


async def test_password_backlog_is_bounded(h):
    h.ctx.passwords._max_pending = 2
    responses = await asyncio.gather(
        *(login_status(h, f"u{n}@example.com", PASSWORD) for n in range(12))
    )
    statuses = {r.status_code for r in responses}
    assert statuses <= {401, 503}
    assert h.ctx.passwords._pending == 0
    assert (await login_status(h, "u@example.com", PASSWORD)).status_code == 401
