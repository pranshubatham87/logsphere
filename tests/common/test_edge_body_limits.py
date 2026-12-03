"""Body deadline and pending-body caps shared by every API."""

import asyncio

import httpx
import pytest
from fastapi import FastAPI, Request

from logsphere.common.http import install_common
from logsphere.contracts.errors import Forbidden


def make_app(**options) -> FastAPI:
    app = FastAPI()
    app.state.calls = []
    install_common(app, service="edge-test", max_body_bytes=1_000, **options)

    @app.api_route("/echo", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def echo(request: Request):
        app.state.calls.append(await request.body())
        return {"size": len(app.state.calls[-1])}

    return app


class Raw:
    """One request over raw ASGI: sends the given messages, then goes silent."""

    def __init__(self, app, *messages, method="POST", path="/echo", ip="10.0.0.1", headers=()):
        self.status = None
        self.reads = 0
        queue = list(messages)

        async def receive():
            self.reads += 1
            if queue:
                return queue.pop(0)
            await asyncio.Event().wait()

        async def send(message):
            if message["type"] == "http.response.start":
                self.status = message["status"]

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": list(headers),
            "client": (ip, 1),
            "server": ("t", 80),
        }
        self.task = asyncio.create_task(app(scope, receive, send))


PART = {"type": "http.request", "body": b"abc", "more_body": True}


def client_for(app, ip="10.0.0.1"):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=(ip, 1)), base_url="http://t"
    )


async def stop(requests):
    for request in requests:
        request.task.cancel()
    await asyncio.gather(*(r.task for r in requests), return_exceptions=True)


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
@pytest.mark.parametrize("path", ["/echo", "/nowhere", "/health/live"])
async def test_every_method_and_path_has_a_body_deadline(method, path):
    app = make_app(body_timeout_seconds=0.05)
    request = Raw(app, PART, method=method, path=path)
    await asyncio.wait_for(request.task, 5)
    assert request.status == 503 and app.state.calls == []


async def test_dripping_bytes_do_not_extend_the_deadline():
    app = make_app(body_timeout_seconds=0.2)

    async def drip():
        while True:
            yield b"x"
            await asyncio.sleep(0.03)

    async with client_for(app) as http:
        response = await asyncio.wait_for(http.post("/echo", content=drip()), 5)
    assert response.status_code == 503 and response.headers["retry-after"] == "1"


async def test_pending_bodies_are_capped_per_client_and_in_total():
    app = make_app(max_pending_bodies=3, max_pending_bodies_per_client=2)
    held = [Raw(app, PART, ip="10.0.0.1") for _ in range(2)]
    try:
        await asyncio.sleep(0.02)
        async with client_for(app, "10.0.0.1") as same, client_for(app, "10.0.0.2") as other:
            assert (await same.post("/echo", content=b"x")).status_code == 503
            assert (await other.post("/echo", content=b"x")).status_code == 200
            held.append(Raw(app, PART, ip="10.0.0.2"))
            await asyncio.sleep(0.02)
            assert (await other.put("/echo", content=b"x")).status_code == 503
            # A declared body on a GET counts too.
            assert (await other.request("GET", "/echo", content=b"x")).status_code == 503
            # Requests without a body are still served.
            assert (await other.get("/echo")).status_code == 200
            assert (await same.get("/health/live")).status_code == 200
    finally:
        await stop(held)
    async with client_for(app) as http:
        assert (await http.post("/echo", content=b"x")).status_code == 200


async def test_slots_are_returned_after_timeouts_and_errors():
    app = make_app(
        body_timeout_seconds=0.05, max_pending_bodies=2, max_pending_bodies_per_client=2
    )
    for _ in range(3):
        slow = [Raw(app, PART) for _ in range(2)]
        await asyncio.wait_for(asyncio.gather(*(r.task for r in slow)), 5)
        assert [r.status for r in slow] == [503, 503]
        async with client_for(app) as http:
            assert (await http.post("/echo", content=b"x" * 2_000)).status_code == 413
            assert (await http.post("/echo", content=b"ok")).status_code == 200


async def test_a_partial_body_never_reaches_the_application():
    app = make_app()
    request = Raw(app, PART, {"type": "http.disconnect"})
    await asyncio.wait_for(request.task, 5)
    assert request.status == 400 and app.state.calls == []


async def test_admission_runs_before_the_body_and_is_always_released():
    released: list = []

    async def admission(scope):
        if scope["path"] == "/nowhere":
            raise Forbidden("no")
        return released.append

    app = make_app(body_timeout_seconds=0.05, admission=admission, max_pending_bodies=0)
    refused = Raw(app, PART, path="/nowhere")
    await asyncio.wait_for(refused.task, 5)
    assert (refused.status, refused.reads, released) == (403, 0, [])

    slow = Raw(app, PART)
    await asyncio.wait_for(slow.task, 5)
    assert slow.status == 503 and released[-1].code == "TEMPORARILY_UNAVAILABLE"

    async with client_for(app) as http:
        # An admitted request is not subject to the shared caps.
        assert (await http.post("/echo", content=b"ok")).status_code == 200
    assert released[-1] is None

    cancelled = Raw(app, PART)
    await asyncio.sleep(0.01)
    await stop([cancelled])
    assert len(released) == 3
