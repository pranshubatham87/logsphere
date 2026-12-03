"""NotificationSender implementations: email, and a router by destination type."""

from __future__ import annotations

from logsphere.alerting.engine import one_line
from logsphere.common.config import Env, Settings
from logsphere.common.smtp import MailError, SmtpTransport
from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import Notification, NotificationSender
from logsphere.notifications.errors import PermanentDeliveryError
from logsphere.notifications.webhook import WebhookSender


class EmailSender:
    """Email through SmtpTransport. MailError is permanent, Unavailable is retried."""

    def __init__(self, transport: SmtpTransport) -> None:
        self._transport = transport

    async def send(self, notification: Notification, config: dict) -> None:
        recipients = config.get("to")
        if not isinstance(recipients, list) or not recipients:
            raise PermanentDeliveryError("destination_misconfigured")
        subject = one_line(notification.subject, 200)
        try:
            await self._transport.send([str(r) for r in recipients], subject, notification.body)
        except MailError:
            raise PermanentDeliveryError("mail_rejected") from None


class CompositeSender:
    def __init__(self, **senders: NotificationSender) -> None:
        self._senders = senders

    @property
    def max_total_seconds(self) -> float:
        return max(getattr(s, "max_total_seconds", 30.0) for s in self._senders.values())

    async def send(self, notification: Notification, config: dict) -> None:
        sender = self._senders.get(notification.destination_type)
        if sender is None:
            raise PermanentDeliveryError("unsupported_destination")
        try:
            await sender.send(notification, config)
        except (Unavailable, PermanentDeliveryError):
            raise
        except Exception:
            # Anything unexpected is not retried blindly and never echoed (it may hold secrets).
            raise PermanentDeliveryError("sender_error") from None


def create_sender(settings: Settings) -> CompositeSender:
    return CompositeSender(
        email=EmailSender(SmtpTransport(settings)),
        webhook=WebhookSender(
            allow_loopback=settings.env in (Env.DEVELOPMENT, Env.TEST),
            timeout_seconds=settings.webhook_timeout_seconds,
        ),
    )
