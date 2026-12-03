from __future__ import annotations

import asyncio
import datetime
import hashlib
import hmac
import json
import ssl
import time
from dataclasses import dataclass, field
from uuid import uuid4

import pytest

from logsphere.contracts.errors import Unavailable
from logsphere.contracts.ports import Notification
from logsphere.notifications.errors import PermanentDeliveryError
from logsphere.notifications.webhook import WebhookSender

SECRET = "whsec-0123456789abcdef"


def notification(**kw) -> Notification:
    values = dict(
        destination_type="webhook", destination_id=uuid4(), alert_id=uuid4(),
        idempotency_key="rule:inc:FIRING:dest", subject="[CRITICAL] FIRING: errors",
        body="Alert: errors", payload={"state": "FIRING", "observed_count": 9},
    )
    values.update(kw)
    return Notification(**values)


@dataclass
class Reply:
    status: int = 200
    headers: dict = field(default_factory=dict)
    body: bytes = b"ok"
    hang: bool = False
    big_body: int = 0


class Server:
    def __init__(self, *replies: Reply, tls: ssl.SSLContext | None = None) -> None:
        self.replies = list(replies) or [Reply()]
        self.requests: list[dict] = []
        self.tls = tls
        self.server: asyncio.base_events.Server | None = None
        self.sent_body_bytes = 0
        self.release = asyncio.Event()
        self.port = 0

    async def start(self) -> Server:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=self.tls)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    @property
    def url(self) -> str:
        return f"{'https' if self.tls else 'http'}://127.0.0.1:{self.port}/hook"

    async def stop(self) -> None:
        self.release.set()
        self.server.close()
        await self.server.wait_closed()

    async def _handle(self, reader, writer) -> None:
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.decode().split("\r\n")
            headers = {k.lower(): v for k, v in (l.split(": ", 1) for l in lines[1:] if ": " in l)}
            body = await reader.readexactly(int(headers.get("content-length", 0)))
            self.requests.append({"line": lines[0], "headers": headers, "body": body})
            reply = self.replies[min(len(self.requests), len(self.replies)) - 1]
            if reply.hang:
                await self.release.wait()
                return
            data = reply.body
            head_out = f"HTTP/1.1 {reply.status} X\r\nContent-Length: {len(data) or reply.big_body}\r\n"
            for k, v in reply.headers.items():
                head_out += f"{k}: {v}\r\n"
            writer.write(head_out.encode() + b"\r\n" + data)
            await writer.drain()
            if reply.big_body:
                chunk = b"x" * 65536
                for _ in range(reply.big_body // 65536):
                    writer.write(chunk)
                    await writer.drain()
                    self.sent_body_bytes += len(chunk)
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.CancelledError, ssl.SSLError):
            pass
        finally:
            writer.close()


def sender(**kw) -> WebhookSender:
    async def no_sleep(_): ...
    kw.setdefault("allow_loopback", True)
    kw.setdefault("sleep", no_sleep)
    kw.setdefault("timeout_seconds", 3.0)
    return WebhookSender(**kw)


async def test_delivery_is_signed_and_carries_idempotency_key():
    server = await Server().start()
    try:
        n = notification()
        await sender().send(n, {"url": server.url, "secret": SECRET})
    finally:
        await server.stop()
    (req,) = server.requests
    h, body = req["headers"], req["body"]
    assert req["line"].startswith("POST /hook HTTP/1.1")
    assert h["idempotency-key"] == n.idempotency_key
    assert h["host"] == f"127.0.0.1:{server.port}" and h["content-type"] == "application/json"
    ts = h["x-logsphere-timestamp"]
    assert abs(int(ts) - time.time()) < 10
    expected = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    assert h["x-logsphere-signature"] == f"v1={expected}"
    document = json.loads(body)
    assert document["id"] == n.idempotency_key and document["event"] == "alert.firing"
    assert document["data"]["observed_count"] == 9
    assert SECRET not in body.decode()


async def test_signature_depends_on_secret_and_body():
    server = await Server().start()
    try:
        await sender().send(notification(), {"url": server.url, "secret": SECRET})
        await sender().send(notification(subject="other"), {"url": server.url, "secret": SECRET})
        await sender().send(notification(), {"url": server.url, "secret": SECRET + "x"})
    finally:
        await server.stop()
    sigs = [r["headers"]["x-logsphere-signature"] for r in server.requests]
    assert len(set(sigs)) == 3


async def test_loopback_is_refused_without_the_development_switch_and_nothing_is_sent():
    server = await Server().start()
    try:
        with pytest.raises(PermanentDeliveryError) as exc:
            await sender(allow_loopback=False).send(notification(), {"url": server.url, "secret": SECRET})
        assert exc.value.category == "destination_blocked"
    finally:
        await server.stop()
    assert server.requests == []


@pytest.mark.parametrize("url", ["https://169.254.169.254/latest", "https://10.0.0.1/", "https://2130706433/",
                                 "https://[::ffff:127.0.0.1]/", "file:///etc/passwd", "https://u:p@example.com/"])
async def test_internal_targets_are_permanent_failures_without_any_connection(url, monkeypatch):
    async def forbidden(*a, **k):
        raise AssertionError("must not connect")
    monkeypatch.setattr(asyncio, "open_connection", forbidden)
    with pytest.raises(PermanentDeliveryError):
        await sender(allow_loopback=False).send(notification(), {"url": url, "secret": SECRET})


async def test_redirects_are_never_followed():
    target = await Server().start()
    redirector = await Server(Reply(302, {"Location": target.url})).start()
    try:
        with pytest.raises(PermanentDeliveryError) as exc:
            await sender().send(notification(), {"url": redirector.url, "secret": SECRET})
        assert exc.value.category == "redirect_not_followed"
        for status in (301, 303, 307, 308):
            redirector.replies = [Reply(status, {"Location": "http://169.254.169.254/"})]
            with pytest.raises(PermanentDeliveryError):
                await sender().send(notification(), {"url": redirector.url, "secret": SECRET})
    finally:
        await target.stop()
        await redirector.stop()
    assert target.requests == []


async def test_retry_classification_and_bounds():
    for status, retried in ((500, True), (502, True), (503, True), (429, True), (408, True),
                            (400, False), (401, False), (403, False), (404, False), (410, False), (422, False)):
        server = await Server(Reply(status)).start()
        try:
            with pytest.raises(Unavailable if retried else PermanentDeliveryError):
                await sender(max_attempts=3).send(notification(), {"url": server.url, "secret": SECRET})
        finally:
            await server.stop()
        assert len(server.requests) == (3 if retried else 1), status


async def test_recovers_after_transient_errors_and_backoff_has_jitter_and_cap():
    server = await Server(Reply(503), Reply(500), Reply(200)).start()
    delays = []

    async def record(d):
        delays.append(d)

    try:
        await sender(max_attempts=3, sleep=record, base_delay_seconds=1.0, max_delay_seconds=1.5,
                     random_fraction=lambda: 0.5).send(notification(), {"url": server.url, "secret": SECRET})
    finally:
        await server.stop()
    assert len(server.requests) == 3
    assert delays == [0.5, 0.75]  # full jitter over min(cap, base * 2^n)
    assert len({r["headers"]["idempotency-key"] for r in server.requests}) == 1


async def test_strict_timeout_on_a_silent_receiver():
    server = await Server(Reply(hang=True)).start()
    started = time.monotonic()
    try:
        with pytest.raises(Unavailable):
            await sender(timeout_seconds=0.4, max_attempts=2).send(notification(), {"url": server.url, "secret": SECRET})
        elapsed = time.monotonic() - started
    finally:
        await server.stop()
    assert elapsed < 3.0 and len(server.requests) == 2


async def test_connection_refused_is_retryable():
    server = await Server().start()
    url = server.url
    await server.stop()
    with pytest.raises(Unavailable):
        await sender(max_attempts=2).send(notification(), {"url": url, "secret": SECRET})


async def test_huge_response_is_capped_not_buffered():
    server = await Server(Reply(200, body=b"", big_body=50 * 1024 * 1024)).start()
    started = time.monotonic()
    try:
        await sender(max_response_bytes=8192).send(notification(), {"url": server.url, "secret": SECRET})
    finally:
        await server.stop()
    assert time.monotonic() - started < 3
    assert server.sent_body_bytes < 5 * 1024 * 1024  # the connection was closed early


async def test_oversized_response_head_and_garbage_are_retryable_failures():
    async def garbage(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"A" * 100_000)
        await writer.drain()
        writer.close()

    srv = await asyncio.start_server(garbage, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        with pytest.raises(Unavailable):
            await sender(max_attempts=1).send(notification(), {"url": f"http://127.0.0.1:{port}/", "secret": SECRET})
    finally:
        srv.close()
        await srv.wait_closed()


async def test_connects_to_the_vetted_ip_and_never_resolves_a_second_time(monkeypatch):
    """DNS rebinding: the name answers 8.8.8.8 first, then 10.0.0.1. Each attempt resolves once and
    connects to exactly that answer; the later private answer is rejected before connecting."""
    answers = [["8.8.8.8"], ["10.0.0.1"]]
    resolved = []
    connected = []

    async def resolver(host, port):
        resolved.append(host)
        return answers[min(len(resolved), 2) - 1]

    async def fake_open(host, port, **kw):
        connected.append((host, port, kw.get("server_hostname")))
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    s = sender(allow_loopback=False, resolver=resolver, max_attempts=3)
    with pytest.raises(PermanentDeliveryError):
        await s.send(notification(), {"url": "https://rebind.example.com/h", "secret": SECRET})
    assert connected == [("8.8.8.8", 443, "rebind.example.com")]  # the IP, with the name for TLS
    assert resolved == ["rebind.example.com"] * 2  # once per attempt, never during connect


async def test_host_header_keeps_the_name_when_connecting_to_the_ip():
    server = await Server().start()

    async def resolver(host, port):
        return ["127.0.0.1"]

    url = f"http://localhost:{server.port}/h"
    try:
        await sender(resolver=resolver).send(notification(), {"url": url, "secret": SECRET})
    finally:
        await server.stop()
    assert server.requests[0]["headers"]["host"] == f"localhost:{server.port}"


def _self_signed(tmp_path, host="localhost"):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_file, key_file


async def test_tls_is_verified_against_the_host_name_not_the_ip(tmp_path):
    cert_file, key_file = _self_signed(tmp_path)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert_file, key_file)
    server = await Server(tls=server_ctx).start()

    async def resolver(host, port):
        return ["127.0.0.1"]

    url = f"https://localhost:{server.port}/h"
    try:
        trusting = ssl.create_default_context(cafile=str(cert_file))
        await sender(resolver=resolver, ssl_context=trusting).send(notification(), {"url": url, "secret": SECRET})
        assert len(server.requests) == 1
        # an untrusted certificate is a (retryable) failure, and no request reaches the handler
        with pytest.raises(Unavailable):
            await sender(resolver=resolver, max_attempts=1).send(notification(), {"url": url, "secret": SECRET})
        # right certificate but wrong name
        wrong = f"https://wrong.example.com:{server.port}/h"
        with pytest.raises(Unavailable):
            await sender(resolver=resolver, ssl_context=trusting, max_attempts=1).send(notification(), {"url": wrong, "secret": SECRET})
    finally:
        await server.stop()
    assert len(server.requests) == 1


@pytest.mark.parametrize("config", [{}, {"url": "https://example.com/"}, {"url": "https://example.com/", "secret": ""}, {"secret": "x"}])
async def test_misconfigured_destination_is_permanent(config):
    with pytest.raises(PermanentDeliveryError):
        await sender().send(notification(), config)
