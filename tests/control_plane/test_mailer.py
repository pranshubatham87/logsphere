import io
import logging

import pytest
import structlog

from logsphere.common.config import Settings
from logsphere.common.logging import configure_logging
from logsphere.common.smtp import MailError
from logsphere.contracts.errors import Unavailable
from logsphere.control_plane.mailer import (
    SmtpMailer,
    UndeliveredMailer,
    create_mailer,
    normalize_base_url,
)

EMAIL = "user@example.com"


class FakeTransport:
    def __init__(self, failures=()):
        self.sent: list[tuple[list[str], str, str]] = []
        self.failures = list(failures)

    async def send(self, recipients, subject, body):
        if self.failures:
            raise self.failures.pop(0)
        self.sent.append((list(recipients), subject, body))


async def test_every_mail_has_a_link_from_the_base_url_and_the_token_only_there():
    transport = FakeTransport()
    mailer = SmtpMailer(transport, "https://app.example.com/")
    await mailer.send_password_reset(EMAIL, "ls_mgmt_p_TOKEN1")
    await mailer.send_invitation(EMAIL, 'Acme\r\nBcc: evil@example.com', "ls_mgmt_i_TOKEN2")
    await mailer.send_email_verification(EMAIL, "ls_mgmt_v_TOKEN3")
    await mailer.send_account_exists(EMAIL)
    reset, invite, verify, exists = transport.sent
    assert "https://app.example.com/reset-password#token=ls_mgmt_p_TOKEN1" in reset[2]
    assert "https://app.example.com/accept-invitation#token=ls_mgmt_i_TOKEN2" in invite[2]
    assert "https://app.example.com/verify-email#token=ls_mgmt_v_TOKEN3" in verify[2]
    assert "TOKEN" not in exists[2] and "TOKEN" not in exists[1]
    for recipients, subject, _ in transport.sent:
        assert recipients == [EMAIL]
        assert "TOKEN" not in subject and "\r" not in subject and "\n" not in subject


@pytest.mark.parametrize(
    "bad",
    ["", "ftp://x.example.com", "https://u:p@x.example.com", "https://x.example.com/?a=1",
     "https://x.example.com/#f", "/relative", "https://x .example.com"],
)
def test_bad_base_urls_are_refused(bad):
    with pytest.raises(ValueError):
        normalize_base_url(bad)


def test_factory_needs_a_base_url_only_when_smtp_is_configured(monkeypatch):
    monkeypatch.delenv("LOGSPHERE_PUBLIC_BASE_URL", raising=False)
    plain = Settings(_env_file=None, env="test", secret_key="s" * 40)
    assert isinstance(create_mailer(plain), UndeliveredMailer)
    smtp = Settings(_env_file=None, env="test", secret_key="s" * 40,
                    smtp_host="localhost", smtp_from="no-reply@example.com")
    with pytest.raises(ValueError):
        create_mailer(smtp)
    assert isinstance(create_mailer(smtp, "https://app.example.com"), SmtpMailer)
    monkeypatch.setenv("LOGSPHERE_PUBLIC_BASE_URL", "https://env.example.com")
    assert isinstance(create_mailer(smtp), SmtpMailer)


async def test_transient_failures_are_retried_then_delivered(make_harness, monkeypatch):
    h = await make_harness(mail_retry_base_seconds=0.0)
    await h.register(EMAIL)
    calls = []

    async def flaky(email, token):
        calls.append(token)
        if len(calls) < 3:
            raise Unavailable("down")
        h.mailer.resets.append((email, token))

    monkeypatch.setattr(h.mailer, "send_password_reset", flaky)
    await h.call(None, "POST", "/v1/auth/forgot-password", 202, json={"email": EMAIL})
    assert len(calls) == 3 and len(set(calls)) == 1  # same token, not a new reset each time
    assert h.mailer.resets == [(EMAIL, calls[0])]


async def test_permanent_refusal_is_not_retried(make_harness, monkeypatch):
    h = await make_harness(mail_retry_base_seconds=0.0)
    await h.register(EMAIL)
    calls = []

    async def refused(email, token):
        calls.append(1)
        raise MailError("refused")

    monkeypatch.setattr(h.mailer, "send_password_reset", refused)
    await h.call(None, "POST", "/v1/auth/forgot-password", 202, json={"email": EMAIL})
    assert len(calls) == 1


async def test_attempts_are_bounded(make_harness, monkeypatch):
    h = await make_harness(mail_retry_base_seconds=0.0, mail_max_attempts=4)
    await h.register(EMAIL)
    calls = []

    async def down(email, token):
        calls.append(1)
        raise Unavailable("down")

    monkeypatch.setattr(h.mailer, "send_password_reset", down)
    await h.call(None, "POST", "/v1/auth/forgot-password", 202, json={"email": EMAIL})
    assert len(calls) == 4
    assert h.ctx._pending_mail == 0


async def test_failures_do_not_reveal_whether_an_account_exists(make_harness, monkeypatch):
    h = await make_harness(mail_retry_base_seconds=0.0)
    await h.register(EMAIL)

    async def down(email, token):
        raise Unavailable("down")

    monkeypatch.setattr(h.mailer, "send_password_reset", down)
    answers = []
    for address in (EMAIL, "nobody@example.com"):
        response = await h.client.post("/v1/auth/forgot-password", json={"email": address})
        answers.append((response.status_code, response.json()))
    assert answers[0] == answers[1] and answers[0][0] == 202


async def test_undeliverable_invitation_is_surfaced_in_the_audit_log(make_harness, monkeypatch):
    h = await make_harness(mail_retry_base_seconds=0.0)
    owner = await h.signup("owner@example.com")
    org = await h.organization(owner)

    async def down(email, organization_name, token):
        raise Unavailable("down")

    monkeypatch.setattr(h.mailer, "send_invitation", down)
    invitation = await h.invite(owner, org, "new@example.com", "member")
    body = await h.call(owner, "GET", f"/v1/organizations/{org}/audit-events", 200)
    failed = [e for e in body["data"] if e["action"] == "invitation.delivery_failed"]
    assert [e["target_id"] for e in failed] == [invitation]
    assert "ls_mgmt" not in str(body)


async def test_tokens_never_reach_logs_when_the_transport_fails(make_harness, monkeypatch):
    root = logging.getLogger()
    saved = root.handlers[:], root.level
    stream = io.StringIO()
    configure_logging("control-plane", level="DEBUG", stream=stream)
    try:
        h = await make_harness(mail_retry_base_seconds=0.0)
        await h.register(EMAIL)
        tokens = []
        transport = FakeTransport(failures=[Unavailable("down")] * 5)
        mailer = SmtpMailer(transport, "https://app.example.com")

        async def send(email, token):
            tokens.append(token)
            await mailer.send_password_reset(email, token)

        monkeypatch.setattr(h.mailer, "send_password_reset", send)
        await h.call(None, "POST", "/v1/auth/forgot-password", 202, json={"email": EMAIL})
        output = stream.getvalue()
    finally:
        root.handlers, root.level = saved
        structlog.reset_defaults()
    assert tokens and "mail_delivery_failed" in output
    assert tokens[0] not in output and tokens[0].rsplit("_", 1)[-1] not in output
