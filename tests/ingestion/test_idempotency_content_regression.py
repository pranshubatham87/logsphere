"""Derived event ids must not collide when an Idempotency-Key is reused for different data.

Storage deduplicates on event id, so a collision silently discards the newer event.
"""

import json
import uuid

import httpx

from logsphere.common.config import Settings
from logsphere.contracts.models import EventEnvelope, Principal, Scope
from logsphere.contracts.ports import PublishAck
from logsphere.ingestion.main import create_app
from logsphere.ratelimit.memory import MemoryRateLimiter


class Verifier:
    def __init__(self) -> None:
        self.principal = Principal(
            key_id=uuid.uuid4(),
            tenant_id=uuid.uuid4(),
            project_id=uuid.uuid4(),
            scopes=frozenset({Scope.INGEST}),
        )

    async def verify(self, token: str) -> Principal:
        return self.principal


class Broker:
    def __init__(self) -> None:
        self.values: list[bytes] = []

    async def publish(self, key: str, value: bytes) -> PublishAck:
        self.values.append(value)
        return PublishAck(partition=0, offset=len(self.values) - 1)

    async def ping(self) -> None:
        pass


async def ids_for(*bodies: str) -> list[list[str]]:
    broker = Broker()
    app = create_app(
        Settings(_env_file=None, env="test", secret_key="x" * 32),
        key_verifier=Verifier(),
        broker=broker,
        rate_limiter=MemoryRateLimiter(),
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for events in bodies:
            response = await client.post(
                "/v1/ingest/logs",
                content=f'{{"environment":"production","events":{events}}}'.encode(),
                headers={"Authorization": "Bearer ls_ingest_a_b", "Idempotency-Key": "same-key"},
            )
            assert response.status_code == 202, response.text
    return [
        [event.event_id for event in EventEnvelope.model_validate_json(value).events]
        for value in broker.values
    ]


async def test_reused_key_with_different_content_gets_new_ids():
    first, second = await ids_for('[{"m":"a"},{"m":"same"}]', '[{"m":"b"},{"m":"same"}]')
    assert first[0] != second[0]
    assert first[1] == second[1]


async def test_retry_gets_the_same_ids_even_if_json_formatting_differs():
    first, second = await ids_for(
        '[{"a":1,"b":{"c":2,"d":3}}]', json.dumps([{"b": {"d": 3, "c": 2}, "a": 1}], indent=2)
    )
    assert first == second


async def test_value_types_are_part_of_the_content():
    first, second = await ids_for('[{"m":1}]', '[{"m":"1"}]')
    assert first != second
