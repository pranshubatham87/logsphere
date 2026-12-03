import asyncio
import smtplib

import pytest

from logsphere.common.config import Settings
from logsphere.common.smtp import MailError, SmtpTransport, build_message
from logsphere.contracts.errors import Unavailable


def settings(**kw):
    return Settings(
        _env_file=None, env="test", secret_key="x" * 32, smtp_host="mail.test", smtp_from="a@x.test", **kw
    )


@pytest.mark.parametrize(
    "recipients, subject",
    [
        (["a@x.test\r\nBcc: evil@x.test"], "s"),
        (["a@x.test"], "s\r\nBcc: evil@x.test"),
        (["Name <a@x.test>"], "s"),
        (["not-an-address"], "s"),
        ([], "s"),
        (["a@x.test"] * 21, "s"),
        (["a@x.test"], "s" * 201),
    ],
)
def test_unsafe_messages_are_refused(recipients, subject):
    with pytest.raises(MailError):
        build_message("from@x.test", recipients, subject, "body")


def test_body_with_header_like_lines_stays_in_the_body():
    message, to = build_message("from@x.test", ["a@x.test"], "s", "hi\nBcc: evil@x.test\n")
    assert to == ["a@x.test"] and message["Bcc"] is None


async def test_unconfigured_transport_is_unavailable_not_a_crash():
    transport = SmtpTransport(Settings(_env_file=None, env="test", secret_key="x" * 32))
    assert not transport.configured
    with pytest.raises(Unavailable):
        await transport.send(["a@x.test"], "s", "b")


class FakeSMTP:
    instances: list = []
    fail = None

    def __init__(self, host, port, timeout):
        self.sent, self.tls, self.login_args = [], False, None
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self, context):
        self.tls = context is not None

    def login(self, user, password):
        self.login_args = (user, password)

    def send_message(self, message, to_addrs):
        if FakeSMTP.fail:
            raise FakeSMTP.fail
        self.sent.append((message, to_addrs))


@pytest.fixture
def fake(monkeypatch):
    FakeSMTP.instances, FakeSMTP.fail = [], None
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    return FakeSMTP


async def test_sends_with_tls_and_login(fake):
    transport = SmtpTransport(settings(smtp_username="u", smtp_password="p"))
    await transport.send(["a@x.test", "b@x.test"], "subject", "body")
    client = fake.instances[0]
    assert client.tls and client.login_args == ("u", "p")
    assert client.sent[0][1] == ["a@x.test", "b@x.test"]


@pytest.mark.parametrize(
    "error, expected",
    [
        (smtplib.SMTPRecipientsRefused({"a@x.test": (550, b"no")}), MailError),
        (smtplib.SMTPDataError(554, b"rejected"), MailError),
        (smtplib.SMTPDataError(451, b"try later"), Unavailable),
        (smtplib.SMTPServerDisconnected("gone"), Unavailable),
        (ConnectionRefusedError(), Unavailable),
    ],
)
async def test_errors_are_classified(fake, error, expected):
    fake.fail = error
    with pytest.raises(expected):
        await SmtpTransport(settings()).send(["a@x.test"], "s", "b")


async def test_a_hung_server_is_cut_off(monkeypatch):
    import time

    class Hang(FakeSMTP):
        def send_message(self, message, to_addrs):
            time.sleep(1.5)

    monkeypatch.setattr(smtplib, "SMTP", Hang)
    transport = SmtpTransport(settings(smtp_timeout_seconds=0.2))
    with pytest.raises(Unavailable):
        await asyncio.wait_for(transport.send(["a@x.test"], "s", "b"), 5)
