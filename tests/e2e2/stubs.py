"""External endpoints, written for the tests: a webhook receiver and a minimal SMTP server.

Everything else in the end-to-end suite is the real product. These two stand in for the
customer's webhook endpoint and for a mail server, which are outside the product.
"""

from __future__ import annotations

import asyncio
import base64
import threading
import time
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass
class Hook:
    path: str
    headers: dict[str, str]
    body: bytes
    at: float = field(default_factory=time.time)


class WebhookReceiver:
    """Records every POST. The reply status can be scripted per path."""

    def __init__(self) -> None:
        self.hooks: list[Hook] = []
        self.statuses: dict[str, int] = {}
        self._lock = threading.Lock()
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                with receiver._lock:
                    receiver.hooks.append(
                        Hook(self.path, {k.lower(): v for k, v in self.headers.items()}, body)
                    )
                    status = receiver.statuses.get(self.path, 200)
                self.send_response(status)
                self.send_header("Content-Length", "2")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self.port = self._server.server_address[1]

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.port}/{name}"

    def received(self, name: str) -> list[Hook]:
        with self._lock:
            return [h for h in self.hooks if h.path == f"/{name}"]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(5)


@dataclass
class Mail:
    sender: str
    recipients: list[str]
    raw: bytes
    authenticated: tuple[str, str] | None

    @property
    def message(self):
        return message_from_bytes(self.raw, policy=policy.default)

    @property
    def subject(self) -> str:
        return str(self.message["Subject"])

    @property
    def text(self) -> str:
        return self.message.get_content()


class SmtpStub:
    """Plain SMTP (no TLS) with AUTH PLAIN, enough for smtplib to deliver one message."""

    def __init__(self, *, user: str = "", password: str = "") -> None:
        self.mails: list[Mail] = []
        self._user, self._password = user, password
        self._lock = threading.Lock()
        self._loop = asyncio.new_event_loop()
        started = threading.Event()
        self.port = 0

        async def boot() -> asyncio.Server:
            server = await asyncio.start_server(self._session, "127.0.0.1", 0)
            self.port = server.sockets[0].getsockname()[1]
            return server

        def run() -> None:
            asyncio.set_event_loop(self._loop)
            self._server = self._loop.run_until_complete(boot())
            started.set()
            self._loop.run_forever()

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()
        assert started.wait(10), "smtp stub did not start"

    def sent(self, recipient: str | None = None) -> list[Mail]:
        with self._lock:
            mails = list(self.mails)
        if recipient is None:
            return mails
        return [m for m in mails if recipient in m.recipients]

    async def _session(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async def say(line: str) -> None:
            writer.write(line.encode() + b"\r\n")
            await writer.drain()

        sender, recipients, auth = "", [], None
        try:
            await say("220 stub ESMTP")
            while True:
                raw = await asyncio.wait_for(reader.readline(), 30)
                if not raw:
                    return
                line = raw.decode("latin-1").rstrip("\r\n")
                verb = line.split(" ", 1)[0].upper()
                if verb in ("EHLO", "HELO"):
                    await say("250-stub")
                    await say("250 AUTH PLAIN")
                elif verb == "AUTH":
                    parts = line.split(" ")
                    decoded = base64.b64decode(parts[2]).split(b"\x00") if len(parts) > 2 else []
                    got = (decoded[1].decode(), decoded[2].decode()) if len(decoded) == 3 else None
                    if got == (self._user, self._password):
                        auth = got
                        await say("235 ok")
                    else:
                        await say("535 bad credentials")
                elif verb == "MAIL":
                    sender = line.split(":", 1)[1].strip().strip("<>").split(">")[0]
                    recipients = []
                    await say("250 ok")
                elif verb == "RCPT":
                    recipients.append(line.split(":", 1)[1].strip().strip("<>").split(">")[0])
                    await say("250 ok")
                elif verb == "DATA":
                    await say("354 go ahead")
                    data = await asyncio.wait_for(reader.readuntil(b"\r\n.\r\n"), 30)
                    body = data[:-5].replace(b"\r\n..", b"\r\n.")
                    with self._lock:
                        self.mails.append(Mail(sender, list(recipients), body, auth))
                    await say("250 queued")
                elif verb == "QUIT":
                    await say("221 bye")
                    return
                else:
                    await say("250 ok")
        except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            return
        finally:
            writer.close()

    def close(self) -> None:
        async def stop() -> None:
            self._server.close()
            await self._server.wait_closed()
            current = asyncio.current_task()
            pending = [t for t in asyncio.all_tasks() if t is not current]
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            self._loop.call_soon(self._loop.stop)

        asyncio.run_coroutine_threadsafe(stop(), self._loop)
        self._thread.join(5)
