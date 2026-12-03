from __future__ import annotations

import uuid
from dataclasses import dataclass

import pytest

from tests.e2e2.stack import Processes
from tests.e2e2.stubs import SmtpStub, WebhookReceiver


@dataclass
class Live:
    processes: Processes
    webhook: WebhookReceiver
    smtp: SmtpStub
    smtp_password: str

    def url(self, name: str) -> str:
        return self.processes.url(name)


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    """init-db, then the five processes, with a webhook receiver and an SMTP stub on loopback."""
    smtp_password = "smtp-canary-" + uuid.uuid4().hex
    smtp = SmtpStub(user="alerts", password=smtp_password)
    webhook = WebhookReceiver()
    processes = Processes(
        tmp_path_factory.mktemp("live"),
        extra_env={
            "LOGSPHERE_BROKER_LEASE_SECONDS": "10",
            "LOGSPHERE_PUBLIC_BASE_URL": "http://dashboard.test",
            "LOGSPHERE_SMTP_HOST": "127.0.0.1",
            "LOGSPHERE_SMTP_PORT": str(smtp.port),
            "LOGSPHERE_SMTP_FROM": "alerts@logsphere.test",
            "LOGSPHERE_SMTP_STARTTLS": "false",
            "LOGSPHERE_SMTP_USERNAME": "alerts",
            "LOGSPHERE_SMTP_PASSWORD": smtp_password,
        },
    )
    try:
        processes.start_all()
        yield Live(processes, webhook, smtp, smtp_password)
        assert processes.dead() == {}, f"a process died during the tests: {processes.dead()}"
    finally:
        processes.kill_all()
        webhook.close()
        smtp.close()
