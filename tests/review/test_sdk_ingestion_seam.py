"""SDK -> real ingestion app. One bad event must not destroy the rest of its batch."""

import json
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient

from logsphere.common.config import Settings
from logsphere.contracts.models import Principal, Scope
from logsphere.contracts.ports import PublishAck
from logsphere.ingestion.main import create_app
from logsphere.ratelimit.memory import MemoryRateLimiter
from logsphere_sdk import LogSphereClient

TOKEN = "ls_ingest_review"


class Verifier:
    async def verify(self, token):
        return Principal(
            key_id=uuid.uuid4(), tenant_id=uuid.uuid4(), project_id=uuid.uuid4(),
            scopes=frozenset({Scope.INGEST}),
        )


class Broker:
    def __init__(self):
        self.events = []

    async def publish(self, key, value):
        self.events += json.loads(value)["events"]
        return PublishAck(partition=0, offset=0)

    async def ping(self):
        pass


@pytest.mark.parametrize(
    "poison",
    [
        pytest.param({"message": "binary \x00 byte"}, id="null_byte_in_message"),
        pytest.param({"message": "m", "attributes": {"k" * 300: 1}}, id="long_key_cut_to_267"),
        pytest.param({"message": "m", "attributes": {"": 1}}, id="empty_key"),
        pytest.param({"message": "m", "attributes": {"a\nb": 1}}, id="newline_in_key"),
        pytest.param(
            {"message": "m", "attributes": {f"k{i}": i for i in range(1100)}},
            id="over_1000_fields",
        ),
        pytest.param({"message": "m", "event_id": "good-0"}, id="repeated_event_id"),
    ],
)
def test_one_unacceptable_event_does_not_lose_the_whole_batch(poison):
    broker = Broker()
    app = create_app(
        Settings(_env_file=None, env="test", secret_key="x" * 32),
        key_verifier=Verifier(), broker=broker, rate_limiter=MemoryRateLimiter(),
    )
    with TestClient(app) as server:

        def forward(request: httpx.Request) -> httpx.Response:
            answer = server.post(
                request.url.path, content=request.content, headers=dict(request.headers)
            )
            return httpx.Response(answer.status_code, headers=answer.headers, content=answer.content)

        client = LogSphereClient(
            TOKEN, "http://localhost:1", transport=httpx.MockTransport(forward), flush_interval=30
        )
        for number in range(20):
            client.emit({"event_id": f"good-{number}", "message": "fine"})
        client.emit(poison)
        client.flush(10)
        client.close(2)

    delivered = {e["event_id"] for e in broker.events}
    missing = [n for n in range(20) if f"good-{n}" not in delivered]
    assert not missing, f"{len(missing)} valid events lost; drops={dict(client.stats().dropped)}"
