"""Denial of service against the ingestion edge by unauthenticated callers."""

import asyncio
import uuid

import httpx

from logsphere.common.config import Settings
from logsphere.contracts.errors import Unauthorized
from logsphere.contracts.models import Principal, Scope
from logsphere.contracts.ports import PublishAck
from logsphere.ingestion.main import IngestionLimits, create_app
from logsphere.ratelimit.memory import MemoryRateLimiter

URL = "/v1/ingest/logs"
GOOD = "ls_ingest_good"
BODY = {"environment": "prod", "events": [{"message": "hi"}]}


class Verifier:
    principal = Principal(
        key_id=uuid.uuid4(), tenant_id=uuid.uuid4(), project_id=uuid.uuid4(),
        scopes=frozenset({Scope.INGEST}),
    )

    async def verify(self, token):
        if token != GOOD:
            raise Unauthorized("Invalid ingestion key")
        return self.principal


class Broker:
    async def publish(self, key, value):
        return PublishAck(partition=0, offset=0)

    async def ping(self):
        pass


def make_app(**limits):
    return create_app(
        Settings(_env_file=None, env="test", secret_key="x" * 32),
        key_verifier=Verifier(), broker=Broker(), rate_limiter=MemoryRateLimiter(),
        limits=IngestionLimits(**limits),
    )


def client(app):
    # The same peer address for everyone: a reverse proxy or a NAT gateway.
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("10.0.0.1", 1)), base_url="http://t"
    )


async def test_bad_keys_from_a_shared_address_do_not_block_a_valid_key():
    app = make_app()
    async with client(app) as http:
        for _ in range(30):
            await http.post(URL, json=BODY, headers={"Authorization": "Bearer junk"})
        answer = await http.post(URL, json=BODY, headers={"Authorization": f"Bearer {GOOD}"})
    assert answer.status_code == 202, answer.json()


def stalled_request(app, method):
    """An unauthenticated client that sends part of a body and then nothing."""
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": b"x" * 1000, "more_body": True}
        await asyncio.Event().wait()

    async def send(message):
        pass

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
        "scheme": "http", "path": URL, "raw_path": URL.encode(), "query_string": b"",
        "root_path": "", "headers": [], "client": ("203.0.113.9", 1), "server": ("t", 80),
    }
    return asyncio.create_task(app(scope, receive, send))


async def cancel(tasks):
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def test_unauthenticated_slow_bodies_do_not_exhaust_ingestion_capacity():
    app = make_app(max_in_flight=4, body_timeout_seconds=5)
    attackers = [stalled_request(app, "POST") for _ in range(4)]
    try:
        await asyncio.sleep(0.05)
        async with client(app) as http:
            answer = await http.post(URL, json=BODY, headers={"Authorization": f"Bearer {GOOD}"})
        assert answer.status_code == 202, answer.json()
    finally:
        await cancel(attackers)


async def test_non_post_bodies_are_bounded_in_time_and_number():
    """BackpressureMiddleware only guards POST; EdgeMiddleware buffers every method."""
    app = make_app(max_in_flight=4, body_timeout_seconds=0.2)
    attackers = [stalled_request(app, "PUT") for _ in range(40)]
    try:
        _, pending = await asyncio.wait(attackers, timeout=1.5)
        assert len(pending) <= 4, f"{len(pending)} stalled bodies still buffered, no deadline"
    finally:
        await cancel(attackers)
