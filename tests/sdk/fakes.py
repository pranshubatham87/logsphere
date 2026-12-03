"""A scripted ingestion server for httpx.MockTransport and a manual clock."""

from __future__ import annotations

import json
import threading

import httpx

from logsphere_sdk import LogSphereClient

KEY = "ls_ingest_abcd_canarySECRETvalue"
URL = "https://logs.example.test"


class Server:
    """Records every request. `script` entries are used first, then `default`.

    An entry is a status code, an httpx.Response, an exception to raise, or a
    callable taking the decoded body and returning one of those.
    """

    def __init__(self, *script, default=202) -> None:
        self.script = list(script)
        self.default = default
        self.requests: list[httpx.Request] = []
        self.accepted: list[dict] = []  # events of requests answered with 202
        self.threads: set[int] = set()
        self.open = threading.Event()
        self.open.set()
        self._changed = threading.Condition()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        with self._changed:
            self.requests.append(request)
            self.threads.add(threading.get_ident())
            answer = self.script.pop(0) if self.script else self.default
            self._changed.notify_all()
        assert self.open.wait(20), "test left the server blocked"
        if callable(answer) and not isinstance(answer, type):
            answer = answer(body)
        if isinstance(answer, BaseException):
            raise answer
        if isinstance(answer, int):
            answer = httpx.Response(answer)
        if answer.status_code == 202:
            with self._changed:
                self.accepted.extend(body["events"])
        return answer

    def wait_requests(self, count: int) -> None:
        with self._changed:
            assert self._changed.wait_for(lambda: len(self.requests) >= count, 10), (
                f"only {len(self.requests)} requests arrived, expected {count}"
            )

    def bodies(self) -> list[dict]:
        return [json.loads(r.content) for r in self.requests]

    def keys(self) -> list[str]:
        return [r.headers["idempotency-key"] for r in self.requests]


class Clock:
    """Time moves only when the SDK sleeps or the test advances it."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def make_client(server, **options) -> LogSphereClient:
    # A long interval: batches go out only when full, flushed or closed.
    options.setdefault("flush_interval", 3600)
    options.setdefault("shutdown_timeout", 10)
    return LogSphereClient(KEY, URL, transport=httpx.MockTransport(server), **options)


def wake(client: LogSphereClient) -> None:
    """Let the sender look at an injected clock again."""
    with client._cond:
        client._cond.notify_all()
