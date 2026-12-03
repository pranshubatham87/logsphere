"""Outgoing mail over SMTP (standard library only, run off the event loop)."""

from __future__ import annotations

import asyncio
import smtplib
import ssl
from collections.abc import Sequence
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr

import structlog

from logsphere.common.config import Settings
from logsphere.contracts.errors import Unavailable

logger = structlog.get_logger("logsphere.smtp")

MAX_RECIPIENTS = 20
MAX_SUBJECT = 200
MAX_BODY_BYTES = 200_000


class MailError(Exception):
    """The message itself is unacceptable. Retrying cannot help."""


def _clean_address(value: str) -> str:
    if any(c in value for c in "\r\n\x00"):
        raise MailError("invalid address")
    _name, address = parseaddr(value)
    if not address or address != value.strip() or "@" not in address or len(address) > 254:
        raise MailError("invalid address")
    return address


def build_message(
    sender: str, recipients: Sequence[str], subject: str, body: str
) -> tuple[EmailMessage, list[str]]:
    if not recipients or len(recipients) > MAX_RECIPIENTS:
        raise MailError("recipient count out of range")
    if any(c in subject for c in "\r\n\x00") or len(subject) > MAX_SUBJECT:
        raise MailError("invalid subject")
    if len(body.encode("utf-8")) > MAX_BODY_BYTES:
        raise MailError("body too large")
    from_address = _clean_address(sender)
    to_addresses = [_clean_address(r) for r in recipients]
    message = EmailMessage()
    message["From"] = from_address
    message["To"] = ", ".join(to_addresses)
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(domain=from_address.split("@", 1)[1])
    message.set_content(body)
    return message, to_addresses


class SmtpTransport:
    def __init__(self, settings: Settings) -> None:
        self._host = settings.smtp_host
        self._port = settings.smtp_port
        self._username = settings.smtp_username
        self._password = settings.smtp_password.get_secret_value()
        self._sender = settings.smtp_from
        self._starttls = settings.smtp_starttls
        self._timeout = settings.smtp_timeout_seconds

    @property
    def configured(self) -> bool:
        return bool(self._host and self._sender)

    async def send(self, recipients: Sequence[str], subject: str, body: str) -> None:
        """Raises MailError (permanent) or Unavailable (retry later)."""
        if not self.configured:
            raise Unavailable("Mail is not configured")
        message, to_addresses = build_message(self._sender, recipients, subject, body)
        try:
            await asyncio.wait_for(
                asyncio.to_thread(self._deliver, message, to_addresses), self._timeout * 2
            )
        except (smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError) as exc:
            code = getattr(exc, "smtp_code", 0)
            if isinstance(exc, smtplib.SMTPRecipientsRefused) or 500 <= code < 600:
                raise MailError("message refused") from None
            raise Unavailable("Mail server unavailable") from None
        except (smtplib.SMTPException, OSError, TimeoutError) as exc:
            logger.warning("smtp_failed", error_type=type(exc).__name__)
            raise Unavailable("Mail server unavailable") from None

    def _deliver(self, message: EmailMessage, to_addresses: list[str]) -> None:
        with smtplib.SMTP(self._host, self._port, timeout=self._timeout) as client:
            if self._starttls:
                client.starttls(context=ssl.create_default_context())
            if self._username:
                client.login(self._username, self._password)
            client.send_message(message, to_addrs=to_addresses)
