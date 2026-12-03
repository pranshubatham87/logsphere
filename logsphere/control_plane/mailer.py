"""The mail port and its implementations.

Tokens handed to a Mailer are secrets: deliver them, never log them. They appear only
in the body of the mail, inside a link built from the configured public base URL. The
token is in the URL fragment (``#token=...``), which browsers do not send to servers,
so it stays out of web server logs and Referer headers.

Link shapes (the dashboard must serve these routes):

* password reset:       ``<base>/reset-password#token=<token>``
* invitation:           ``<base>/accept-invitation#token=<token>``
* email verification:   ``<base>/verify-email#token=<token>``
"""

from __future__ import annotations

import os
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

import structlog

from logsphere.common.config import Settings
from logsphere.common.smtp import SmtpTransport

logger = structlog.get_logger("logsphere.control_plane.mail")

PUBLIC_BASE_URL_ENV = "LOGSPHERE_PUBLIC_BASE_URL"


@runtime_checkable
class Mailer(Protocol):
    async def send_password_reset(self, email: str, token: str) -> None: ...

    async def send_invitation(self, email: str, organization_name: str, token: str) -> None: ...

    async def send_account_exists(self, email: str) -> None:
        """Someone tried to register an address that already has an account."""
        ...

    async def send_email_verification(self, email: str, token: str) -> None: ...


class UndeliveredMailer:
    """The default when no mail transport is configured. Drops mail and says so.

    Password recovery and invitations do not work until a real Mailer is supplied.
    """

    async def send_password_reset(self, email: str, token: str) -> None:
        logger.warning("mail_not_delivered", kind="password_reset", reason="no_mailer_configured")

    async def send_invitation(self, email: str, organization_name: str, token: str) -> None:
        logger.warning("mail_not_delivered", kind="invitation", reason="no_mailer_configured")

    async def send_account_exists(self, email: str) -> None:
        logger.warning("mail_not_delivered", kind="account_exists", reason="no_mailer_configured")

    async def send_email_verification(self, email: str, token: str) -> None:
        logger.warning(
            "mail_not_delivered", kind="email_verification", reason="no_mailer_configured"
        )


def normalize_base_url(value: str) -> str:
    """An absolute http(s) URL without credentials, query or fragment; no trailing slash."""
    value = value.strip()
    parts = urlsplit(value)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or any(c in value for c in "\r\n\x00 ")
    ):
        raise ValueError("public_base_url must be an absolute http(s) URL without credentials")
    return value.rstrip("/")


def _sanitize_line(value: str) -> str:
    """A value placed in a mail subject or body line: no control characters."""
    return "".join(c if c.isprintable() else " " for c in value).strip()


class SmtpMailer:
    """Delivers plain-text mail through SmtpTransport.

    Failures raise what the transport raises: ``Unavailable`` (transient; the control
    plane's bounded mail queue retries) or ``MailError`` (permanent; not retried). The
    exception text never contains the token.
    """

    def __init__(self, transport: SmtpTransport, public_base_url: str) -> None:
        self._transport = transport
        self._base = normalize_base_url(public_base_url)

    def _link(self, path: str, token: str) -> str:
        return f"{self._base}/{path}#token={token}"

    async def send_password_reset(self, email: str, token: str) -> None:
        body = (
            "Someone asked to reset the password of your LogSphere account.\n\n"
            "To choose a new password, open this link (it works once and expires soon):\n\n"
            f"{self._link('reset-password', token)}\n\n"
            "If you did not ask for this, ignore this message: your password stays as it is.\n"
        )
        await self._transport.send([email], "Reset your LogSphere password", body)

    async def send_invitation(self, email: str, organization_name: str, token: str) -> None:
        name = _sanitize_line(organization_name)
        body = (
            f"You have been invited to join the organization \"{name}\" on LogSphere.\n\n"
            "Sign in (or create an account with this address) and open this link to accept:\n\n"
            f"{self._link('accept-invitation', token)}\n\n"
            "The invitation expires; ask the person who invited you for a new one if needed.\n"
            "If you did not expect it, ignore this message.\n"
        )
        await self._transport.send([email], f"Invitation to join {name} on LogSphere"[:150], body)

    async def send_account_exists(self, email: str) -> None:
        body = (
            "Someone tried to create a LogSphere account with this address, but an account "
            "already exists.\n\n"
            f"You can sign in at {self._base}/ or reset your password from the sign-in page.\n"
            "If this was not you, no action is needed.\n"
        )
        await self._transport.send([email], "Your LogSphere account", body)

    async def send_email_verification(self, email: str, token: str) -> None:
        body = (
            "Confirm that this address belongs to you to finish setting up your LogSphere "
            "account:\n\n"
            f"{self._link('verify-email', token)}\n\n"
            "If you did not create an account, ignore this message.\n"
        )
        await self._transport.send([email], "Confirm your LogSphere email address", body)


def create_mailer(settings: Settings, public_base_url: str = "") -> Mailer:
    """SmtpMailer when SMTP is configured, otherwise UndeliveredMailer.

    ``public_base_url`` falls back to the LOGSPHERE_PUBLIC_BASE_URL environment
    variable. SMTP configured without a usable base URL is a configuration error:
    mail without working links would only look delivered.
    """
    transport = SmtpTransport(settings)
    if not transport.configured:
        return UndeliveredMailer()
    base = public_base_url or os.environ.get(PUBLIC_BASE_URL_ENV, "")
    if not base:
        raise ValueError(
            "SMTP is configured but no public base URL is set "
            f"(ControlOptions.public_base_url or {PUBLIC_BASE_URL_ENV})"
        )
    return SmtpMailer(transport, base)
