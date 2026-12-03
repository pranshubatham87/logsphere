"""Webhook delivery over a small, strict HTTP/1.1 client.

Why not httpx: the connection must go to the IP address that was vetted against the SSRF rules,
while TLS still verifies the certificate against the host name. Doing that with the socket
directly is simple and leaves no room for redirects, proxies or a second DNS lookup.

Request
-------
POST <path> with a JSON body and these headers:
    X-LogSphere-Timestamp: unix seconds
    X-LogSphere-Signature: v1=<hex HMAC-SHA256 over "<timestamp>.<body>" with the destination secret>
    Idempotency-Key:       stable per state change and destination (receivers deduplicate on it)
Receivers should reject timestamps that are too old and compare signatures in constant time.

Behavior
--------
* Never follows redirects: any 3xx is a permanent failure.
* 2xx is success. 408, 425, 429 and 5xx are retried (Unavailable after the in-call attempts are
  used up); every other status is a permanent failure.
* Every attempt resolves and vets the host again, then connects to the vetted IP.
* One attempt has a hard deadline (connect + TLS + write + response head). The response body is
  never kept; at most max_response_bytes are read and discarded, then the connection is closed.
* In-call retries are bounded (max_attempts) with exponential backoff and full jitter. The outbox
  worker adds a second, slower retry layer; the idempotency key covers duplicates from both.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import random
import ssl
import time
from collections.abc import Awaitable, Callable
from typing import Any

import structlog

from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import Notification
from logsphere.notifications.errors import PermanentDeliveryError
from logsphere.notifications.ssrf import (
    BlockedDestination,
    Resolver,
    default_resolver,
    parse_url,
    vet_target,
)

logger = structlog.get_logger("logsphere.notifications.webhook")

MAX_HEAD_BYTES = 16_384
MAX_BODY_BYTES = 65_536
_RETRYABLE_STATUS = frozenset({408, 425, 429})


def sign(secret: str, timestamp: int, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode() + body, hashlib.sha256)
    return f"v1={mac.hexdigest()}"


def build_body(notification: Notification) -> bytes:
    event = f"alert.{notification.payload.get('state', 'event')}".lower()
    document = {
        "id": notification.idempotency_key,
        "event": event,
        "subject": notification.subject,
        "message": notification.body,
        "data": notification.payload,
    }
    body = json.dumps(document, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    if len(body) > MAX_BODY_BYTES:
        raise PermanentDeliveryError("payload_too_large")
    return body


class WebhookSender:
    def __init__(
        self,
        *,
        allow_loopback: bool = False,
        timeout_seconds: float = 10.0,
        max_attempts: int = 3,
        base_delay_seconds: float = 0.5,
        max_delay_seconds: float = 5.0,
        max_response_bytes: int = 16_384,
        resolver: Resolver = default_resolver,
        ssl_context: ssl.SSLContext | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        random_fraction: Callable[[], float] = random.random,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if max_attempts < 1 or timeout_seconds <= 0:
            raise ValueError("invalid webhook limits")
        self._allow_loopback = allow_loopback
        self._timeout = timeout_seconds
        self._attempts = max_attempts
        self._base = base_delay_seconds
        self._max_delay = max_delay_seconds
        self._max_response = max_response_bytes
        self._resolver = resolver
        self._ssl = ssl_context
        self._sleep = sleep
        self._fraction = random_fraction
        self._clock = clock

    @property
    def max_total_seconds(self) -> float:
        """Upper bound of one send() call, for sizing leases."""
        return self._attempts * (self._timeout + 5.0 + self._max_delay)

    async def send(self, notification: Notification, config: dict) -> None:
        url = config.get("url")
        secret = config.get("secret")
        if not isinstance(url, str) or not isinstance(secret, str) or not secret:
            raise PermanentDeliveryError("destination_misconfigured")
        try:
            target = parse_url(url, allow_loopback=self._allow_loopback)
        except BlockedDestination:
            raise PermanentDeliveryError("destination_blocked") from None
        body = build_body(notification)
        last: Unavailable | None = None
        for attempt in range(self._attempts):
            if attempt:
                delay = min(self._max_delay, self._base * (2 ** (attempt - 1)))
                await self._sleep(delay * self._fraction())
            try:
                status = await self._attempt(target, secret, notification, body)
            except Unavailable as exc:
                last = exc
                continue
            if 200 <= status < 300:
                return
            if status in _RETRYABLE_STATUS or status >= 500:
                last = Unavailable("webhook receiver unavailable")
                continue
            if 300 <= status < 400:
                raise PermanentDeliveryError("redirect_not_followed")
            raise PermanentDeliveryError("rejected_by_receiver")
        raise last or Unavailable("webhook receiver unavailable")

    async def _attempt(self, target: Any, secret: str, notification: Notification, body: bytes) -> int:
        try:
            ip = await vet_target(
                target,
                allow_loopback=self._allow_loopback,
                resolver=self._resolver,
                timeout=min(5.0, self._timeout),
            )
        except BlockedDestination:
            raise PermanentDeliveryError("destination_blocked") from None
        timestamp = int(self._clock())
        headers = [
            ("Host", target.host_header),
            ("User-Agent", "LogSphere-Alerts/1"),
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("Connection", "close"),
            ("Accept", "*/*"),
            ("Idempotency-Key", notification.idempotency_key),
            ("X-LogSphere-Timestamp", str(timestamp)),
            ("X-LogSphere-Signature", sign(secret, timestamp, body)),
        ]
        for _name, value in headers:
            if "\r" in value or "\n" in value:
                raise PermanentDeliveryError("destination_misconfigured")
        head = f"POST {target.path} HTTP/1.1\r\n" + "".join(f"{n}: {v}\r\n" for n, v in headers) + "\r\n"
        try:
            head_bytes = head.encode("ascii")
        except UnicodeEncodeError:
            raise PermanentDeliveryError("destination_misconfigured") from None
        context: ssl.SSLContext | None = None
        if target.scheme == "https":
            context = self._ssl or ssl.create_default_context()
        writer: asyncio.StreamWriter | None = None
        try:
            async with asyncio.timeout(self._timeout):
                reader, writer = await asyncio.open_connection(
                    ip,
                    target.port,
                    ssl=context,
                    server_hostname=target.host if context is not None else None,
                    limit=MAX_HEAD_BYTES,
                )
                writer.write(head_bytes + body)
                await writer.drain()
                status = await self._read_status(reader)
            # The outcome is known; the body is only drained, briefly, so the peer can finish.
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._discard_body(reader), min(2.0, self._timeout))
            return status
        except (TimeoutError, OSError, ssl.SSLError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            logger.info("webhook_attempt_failed")
            raise Unavailable("webhook receiver unreachable") from None
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(Exception):  # best effort; cancellation still propagates
                    await asyncio.wait_for(writer.wait_closed(), 1.0)

    @staticmethod
    async def _read_status(reader: asyncio.StreamReader) -> int:
        raw = await reader.readuntil(b"\r\n\r\n")
        line = raw.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split(" ", 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
            raise OSError("malformed response")
        status = int(parts[1])
        if not 100 <= status <= 599:
            raise OSError("malformed response")
        return status

    async def _discard_body(self, reader: asyncio.StreamReader) -> None:
        """Read and drop at most max_response_bytes; a bigger body is cut off by closing."""
        remaining = self._max_response
        try:
            while remaining > 0:
                chunk = await reader.read(min(4096, remaining))
                if not chunk:
                    return
                remaining -= len(chunk)
        except (OSError, ssl.SSLError):
            return

