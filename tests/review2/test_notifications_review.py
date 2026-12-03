"""Round 2 review of webhook delivery and the SSRF rules. The first two tests FAIL today."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import Notification
from logsphere.notifications.errors import PermanentDeliveryError
from logsphere.notifications.ssrf import BlockedDestination, parse_url
from logsphere.notifications.webhook import WebhookSender


def test_site_local_ipv6_literal_is_refused():
    """fec0::/10 (deprecated site-local) is internal address space on legacy networks. Python's
    ipaddress calls it neither private nor non-global, so check_address lets it through."""
    with pytest.raises(BlockedDestination):
        parse_url("https://[fec0::1]/hook", allow_loopback=False)


def _notification() -> Notification:
    return Notification(
        destination_type="webhook", destination_id=uuid.uuid4(), alert_id=uuid.uuid4(),
        idempotency_key="k:1", subject="s", body="b", payload={"state": "FIRING"},
    )


async def test_url_with_non_ascii_path_is_rejected_or_delivered_never_crashes():
    """parse_url accepts any character above 0x20, but the request head is encoded as ASCII after
    the connection is open. The raw UnicodeEncodeError escapes the retry classification: the
    worker dead-letters it as an opaque 'sender_error' and the create call accepted the url."""
    received: list[bytes] = []

    async def handle(reader, writer):
        received.append(await reader.read(1024))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        sender = WebhookSender(allow_loopback=True, timeout_seconds=2, max_attempts=1)
        url = f"http://127.0.0.1:{port}/héllo"
        try:
            parse_url(url, allow_loopback=True)
        except BlockedDestination:
            return  # refusing it at creation time is a correct fix
        try:
            await sender.send(_notification(), {"url": url, "secret": "s" * 20})
        except (PermanentDeliveryError, Unavailable):
            pass  # a classified failure is acceptable; UnicodeEncodeError is not
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize(
    "url",
    [
        "https://[::ffff:7f00:1]/",
        "https://[::ffff:169.254.169.254]/",
        "https://[64:ff9b::a00:1]/",
        "https://[2002:a00:1::]/",
        "https://[fd00::1]/",
        "https://0x7f000001/",
        "https://017700000001/",
        "https://127.1/",
        "https://2130706433/",
        "https://user:pw@example.org/",
        "https://example.org@127.0.0.1/",
        "https://100.64.0.1/",
        "https://169.254.169.254/latest/meta-data",
        "https://[::]/",
        "https://[::1]/",
        "https://0.0.0.0/",
        "https://example.org%2f@10.0.0.1/",
        "https://example.org\\@10.0.0.1/",
        "http://example.org/",
    ],
)
def test_sound_ssrf_spellings_stay_refused(url):
    with pytest.raises(BlockedDestination):
        parse_url(url, allow_loopback=False)
