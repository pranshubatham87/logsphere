import asyncio
import json
import uuid

import httpx
import pytest
import structlog
from prometheus_client import REGISTRY

from logsphere.broker import create_broker
from logsphere.broker.limits import broker_message_limit
from logsphere.broker.sqlite import SqliteBroker
from logsphere.common.config import Settings
from logsphere.contracts.errors import BrokerUnavailable, Forbidden, Unauthorized, Unavailable
from logsphere.contracts.models import EventEnvelope, Principal, Quota, Scope
from logsphere.contracts.ports import PublishAck
from logsphere.ingestion.main import IngestionLimits, create_app
from logsphere.ratelimit.memory import MemoryRateLimiter

URL = "/v1/ingest/logs"
CANARY = "canary-s3cret-value"
TOKEN = "ls_ingest_abc_" + CANARY


def settings(**overrides) -> Settings:
    return Settings(_env_file=None, env="test", secret_key="x" * 32, **overrides)


def principal(**overrides) -> Principal:
    values = {
        "key_id": uuid.uuid4(),
        "tenant_id": uuid.uuid4(),
        "project_id": uuid.uuid4(),
        "scopes": frozenset({Scope.INGEST}),
        **overrides,
    }
    return Principal(**values)


class Verifier:
    def __init__(self, **tokens) -> None:
        self.tokens = tokens
        self.calls = 0

    async def verify(self, token: str) -> Principal:
        self.calls += 1
        result = self.tokens.get(token)
        if result is None:
            raise Unauthorized("Invalid ingestion key")
        if isinstance(result, Exception):
            raise result
        return result


class Broker:
    def __init__(self) -> None:
        self.messages: list[tuple[str, bytes]] = []
        self.error: Exception | None = None
        self.gate: asyncio.Event | None = None
        self.waiting = 0

    async def publish(self, key: str, value: bytes) -> PublishAck:
        self.waiting += 1
        try:
            if self.gate:
                await self.gate.wait()
            if self.error:
                raise self.error
            self.messages.append((key, value))
            return PublishAck(partition=0, offset=len(self.messages) - 1)
        finally:
            self.waiting -= 1

    async def ping(self) -> None:
        if self.error:
            raise self.error


class DeadLimiter:
    def __init__(self, hang: bool = False) -> None:
        self.hang = hang
        self.calls = 0

    async def acquire(self, key, costs):
        self.calls += 1
        if self.hang:
            await asyncio.sleep(3_600)
        raise Unavailable("down")

    async def close(self):
        pass


class Api:
    def __init__(self, who=None, *, config=None, limiter=None, limits=None, broker=None, **tokens):
        self.who = who or principal()
        self.verifier = Verifier(**{TOKEN: self.who, **tokens})
        self.broker = broker or Broker()
        self.app = create_app(
            config or settings(),
            key_verifier=self.verifier,
            broker=self.broker,
            rate_limiter=limiter or MemoryRateLimiter(),
            limits=limits,
        )

    def client(self, ip="10.0.0.1") -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app, client=(ip, 1234)), base_url="http://test"
        )

    async def post(self, body=None, *, token=TOKEN, headers=None, content=None, ip="10.0.0.1"):
        if content is None:
            content = json.dumps(body if body is not None else batch()).encode()
        all_headers = {"Content-Type": "application/json", **(headers or {})}
        if token is not None:
            all_headers["Authorization"] = f"Bearer {token}"
        async with self.client(ip) as client:
            return await client.post(URL, content=content, headers=all_headers)


def batch(*events, **extra):
    return {"environment": "production", "events": list(events) or [{"message": "hi"}], **extra}


def raw(event_json: str) -> bytes:
    return ('{"environment":"production","events":[' + event_json + "]}").encode()


def sample(name, **labels) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def envelope(api: Api, index=0) -> EventEnvelope:
    return EventEnvelope.model_validate_json(api.broker.messages[index][1])


# ---- Success -------------------------------------------------------------------


async def test_accepts_and_publishes_a_trusted_envelope():
    who = principal(mapping_version=3, retention_days=30)
    api = Api(who)
    events = [
        {"message": "a", "tenant_id": "forged", "project_id": "forged", "Custom Field.x": [1]},
        {"event_id": "evt:1", "n": 2**64 - 1, "m": -(2**63), "f": 1.5, "u": "héllo \U0001f600"},
    ]
    before = sample("logsphere_ingestion_events_total", outcome="accepted")
    body = json.dumps(batch(*events, project=str(who.project_id))).encode()
    response = await api.post(content=body)
    assert response.status_code == 202, response.text
    data = response.json()
    assert data == {
        "accepted": True,
        "batch_id": data["batch_id"],
        "accepted_count": 2,
        "rejected_count": 0,
    }
    key, _ = api.broker.messages[0]
    assert key == f"{who.tenant_id}:{who.project_id}"
    sent = envelope(api)
    assert (sent.tenant_id, sent.project_id) == (who.tenant_id, who.project_id)
    assert (sent.mapping_version, sent.retention_days, sent.environment) == (3, 30, "production")
    assert sent.batch_id == data["batch_id"]
    assert sent.request_id == response.headers["x-request-id"]
    assert [e.data for e in sent.events] == events
    assert sent.events[1].event_id == "evt:1"
    assert sample("logsphere_ingestion_events_total", outcome="accepted") == before + 2
    assert sample("logsphere_ingestion_in_flight_requests") == 0


async def test_idempotency_key_gives_stable_ids_scoped_by_project():
    first, other = Api(), Api()
    headers = {"Idempotency-Key": "retry-1"}
    body = batch({"m": 1}, {"m": 2, "event_id": "mine"}, {"m": 3})
    for api in (first, first, other):
        assert (await api.post(body, headers=headers)).status_code == 202
    a, b, c = envelope(first, 0), envelope(first, 1), envelope(other)
    assert [e.event_id for e in a.events] == [e.event_id for e in b.events]
    assert a.batch_id == b.batch_id != c.batch_id
    assert a.events[1].event_id == "mine"
    assert a.events[0].event_id != c.events[0].event_id
    assert len({e.event_id for e in a.events}) == 3
    await first.post(body)
    await first.post(body)
    assert envelope(first, 2).events[0].event_id != envelope(first, 3).events[0].event_id
    assert envelope(first, 2).batch_id != envelope(first, 3).batch_id


@pytest.mark.parametrize("key", ["", "has space", "x" * 129, "a/b"])
async def test_bad_idempotency_key_is_rejected(key):
    api = Api()
    response = await api.post(headers={"Idempotency-Key": key})
    assert response.status_code == 400 and not api.broker.messages


async def test_end_to_end_with_the_sqlite_broker(tmp_path):
    config = settings()
    broker = SqliteBroker(
        tmp_path / "b.db",
        partitions=4,
        max_backlog=100,
        lease_seconds=30,
        max_message_bytes=broker_message_limit(config),
    )
    try:
        a, b = principal(), principal()
        api = Api(a, config=config, broker=broker, other=b)
        responses = await asyncio.gather(
            *(
                api.post(batch({"owner": str(i % 2)}), token=TOKEN if i % 2 == 0 else "other")
                for i in range(20)
            )
        )
        refused = [(r.status_code, r.text) for r in responses if r.status_code != 202]
        assert not refused, refused
        messages = await broker.consume("g", "c", max_messages=100, wait_seconds=0)
        assert len(messages) == 20, len(messages)
        for message in messages:
            sent = EventEnvelope.model_validate_json(message.value)
            owner = a if sent.events[0].data["owner"] == "0" else b
            assert (sent.tenant_id, sent.project_id) == (owner.tenant_id, owner.project_id)
            assert message.key == f"{owner.tenant_id}:{owner.project_id}"
        async with api.client() as client:
            ready = await client.get("/health/ready")
            assert ready.status_code == 200, ready.text
            await broker.close()
            assert (await client.get("/health/ready")).status_code == 503
        assert (await api.post()).status_code == 503
    finally:
        await broker.close()


# ---- Authentication and authorization ------------------------------------------


async def test_authentication_failures():
    api = Api(revoked=Unauthorized("revoked"), inactive=Forbidden("Project is not active"))
    assert (await api.post(token=None)).status_code == 401
    assert (await api.post(token="nope")).status_code == 401
    assert (await api.post(token="revoked")).status_code == 401
    assert (await api.post(token="inactive")).status_code == 403
    assert not api.broker.messages


async def test_verifier_outage_is_503_and_verifier_hang_times_out():
    api = Api(down=Unavailable("db down"))
    assert (await api.post(token="down")).status_code == 503

    async def hang(token):
        await asyncio.sleep(3_600)

    slow = Api(limits=IngestionLimits(verify_timeout_seconds=0.05))
    slow.verifier.verify = hang
    response = await slow.post()
    assert response.status_code == 503 and not slow.broker.messages


async def test_scope_project_and_environment_are_enforced():
    no_scope = Api(principal(scopes=frozenset({"logs:read"})))
    assert (await no_scope.post()).status_code == 403

    api = Api(principal(environments=frozenset({"staging"})))
    assert (await api.post(batch())).status_code == 403
    allowed = {**batch(), "environment": "staging"}
    assert (await api.post({**allowed, "project": str(uuid.uuid4())})).status_code == 403
    assert (await api.post({**allowed, "project": "not-a-uuid"})).status_code == 400
    assert not api.broker.messages
    upper = str(api.who.project_id).upper()
    assert (await api.post({**allowed, "project": upper})).status_code == 202


async def test_failed_authentication_is_throttled_without_blocking_valid_keys():
    api = Api(limits=IngestionLimits(auth_failure_burst=3, auth_failures_per_second=0.01))
    codes = [(await api.post(token=f"guess{i}", ip="10.9.9.9")).status_code for i in range(8)]
    assert codes == [401, 401, 401, 429, 429, 429, 429, 429]
    throttled = await api.post(token="another", ip="10.9.9.9")
    assert throttled.status_code == 429 and int(throttled.headers["retry-after"]) >= 1
    # A key this instance has never seen still works from the same address.
    assert (await api.post(ip="10.9.9.9")).status_code == 202
    assert (await api.post(token="guess", ip="10.1.1.1")).status_code == 401


async def test_a_refused_key_is_not_verified_again():
    api = Api(limits=IngestionLimits(auth_failure_burst=3, auth_failures_per_second=0.01))
    codes = [(await api.post(token="stale")).status_code for _ in range(10)]
    assert codes == [401] * 3 + [429] * 7  # repeats still use up the allowance
    assert api.verifier.calls == 1


async def test_refusals_are_remembered_only_briefly():
    api = Api(limits=IngestionLimits(rejected_key_cache_seconds=0))
    await api.post(token="late")
    api.verifier.tokens["late"] = api.who
    assert (await api.post(token="late")).status_code == 202


async def test_revocation_is_immediate_for_a_key_that_was_working():
    api = Api()
    assert (await api.post()).status_code == 202
    del api.verifier.tokens[TOKEN]
    assert (await api.post()).status_code == 401
    assert len(api.broker.messages) == 1


async def test_junk_verification_is_bounded_and_known_keys_bypass_the_queue():
    api = Api(
        limits=IngestionLimits(
            auth_failure_burst=1,
            auth_failures_per_second=0.01,
            suspect_verifications_per_address=2,
        )
    )
    assert (await api.post()).status_code == 202  # the good key is now known
    await api.post(token="a")
    await api.post(token="b")  # over the allowance: the address is suspect

    gate = asyncio.Event()
    active = peak = 0
    real = api.verifier.verify

    async def slow(token):
        nonlocal active, peak
        if token != TOKEN:
            active += 1
            peak = max(peak, active)
            await gate.wait()
            active -= 1
        return await real(token)

    api.verifier.verify = slow
    junk = [asyncio.create_task(api.post(token=f"junk{i}")) for i in range(20)]
    while sum(t.done() for t in junk) < 18:
        await asyncio.sleep(0.005)
    assert peak == 2
    assert (await api.post()).status_code == 202
    gate.set()
    assert {r.status_code for r in await asyncio.gather(*junk)} == {429}
    assert (await api.post(token="after")).status_code == 429


async def test_ipv6_addresses_are_throttled_by_network():
    api = Api(limits=IngestionLimits(auth_failure_burst=1, auth_failures_per_second=0.01))
    assert (await api.post(token="x", ip="2001:db8::1")).status_code == 401
    assert (await api.post(token="y", ip="2001:db8::2")).status_code == 429
    assert (await api.post(token="z", ip="2001:db8:1::1")).status_code == 401
    assert (await api.post(ip="2001:db8::3")).status_code == 202


# ---- Admission: before the body is read ----------------------------------------


class Stalled:
    """A POST that sends part of its body and then nothing, driven over raw ASGI."""

    def __init__(self, app, *, token=TOKEN, ip="10.0.0.1", then=None, first=b"{"):
        self.reads = 0
        self.status = None
        headers = [(b"authorization", f"Bearer {token}".encode())] if token else []

        async def receive():
            self.reads += 1
            if self.reads == 1:
                return {"type": "http.request", "body": first, "more_body": True}
            if then:
                return then
            await asyncio.Event().wait()

        async def send(message):
            if message["type"] == "http.response.start":
                self.status = message["status"]

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": URL,
            "raw_path": URL.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": headers,
            "client": (ip, 1),
            "server": ("t", 80),
        }
        self.task = asyncio.create_task(app(scope, receive, send))


async def stop(*requests):
    for request in requests:
        request.task.cancel()
    await asyncio.gather(*(r.task for r in requests), return_exceptions=True)


@pytest.mark.parametrize(
    ("token", "status"), [(None, 401), ("junk", 401), ("readonly", 403), ("inactive", 403)]
)
async def test_the_body_of_a_refused_credential_is_never_read(token, status):
    api = Api(
        readonly=principal(scopes=frozenset()), inactive=Forbidden("Project is not active")
    )
    request = Stalled(api.app, token=token)
    await asyncio.wait_for(request.task, 5)
    assert (request.status, request.reads) == (status, 0)


async def test_slots_are_bounded_per_address_and_per_tenant():
    other = principal()
    api = Api(
        other=other,
        limits=IngestionLimits(
            max_in_flight=10, max_in_flight_per_address=2, max_in_flight_per_tenant=3
        ),
    )
    held = [Stalled(api.app, ip="10.0.0.1") for _ in range(2)]
    held.append(Stalled(api.app, ip="10.0.0.2"))
    try:
        while sum(r.reads == 2 for r in held) < 3:
            await asyncio.sleep(0.005)
        same_address = await api.post(token="other", ip="10.0.0.1")
        assert same_address.json()["error"]["code"] == "INGESTION_OVERLOADED"
        same_tenant = await api.post(ip="10.0.0.3")
        assert same_tenant.status_code == 429
        assert same_tenant.json()["error"]["details"] == {"limit": "tenant_concurrent_requests"}
        assert (await api.post(token="other", ip="10.0.0.3")).status_code == 202
    finally:
        await stop(*held)
    assert sample("logsphere_ingestion_in_flight_requests") == 0
    assert (await api.post(ip="10.0.0.1")).status_code == 202


async def test_a_disconnected_body_is_not_accepted_even_if_it_parses():
    api = Api()
    request = Stalled(
        api.app, first=json.dumps(batch()).encode(), then={"type": "http.disconnect"}
    )
    await asyncio.wait_for(request.task, 5)
    assert request.status == 400 and not api.broker.messages


async def test_tenant_backlog_share_is_429_and_leaves_room_for_others(tmp_path):
    config = settings(broker_max_backlog_messages=10, broker_sqlite_path=str(tmp_path / "b.db"))
    broker = create_broker(config)
    try:
        api = Api(config=config, broker=broker, other=principal())
        before = sample("logsphere_ingestion_rejected_requests_total", reason="tenant_backlog")
        responses = await asyncio.gather(*(api.post() for _ in range(12)))
        assert sorted(r.status_code for r in responses) == [202] * 5 + [429] * 7
        refused = next(r for r in responses if r.status_code == 429)
        assert int(refused.headers["retry-after"]) >= 1
        assert refused.json()["error"]["details"] == {"limit": "tenant_backlog"}
        assert (await api.post(token="other")).status_code == 202
        after = sample("logsphere_ingestion_rejected_requests_total", reason="tenant_backlog")
        assert after == before + 7
    finally:
        await broker.close()


# ---- Validation -----------------------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"[]",
        b'"text"',
        b"\xff\xfe",
        b'{"environment":"production","events":[{"a":NaN}]}',
        b'{"environment":"production","events":[{"a":-Infinity}]}',
        b'{"environment":"production","events":[{"a":1,"a":2}]}',
        b'{"environment":"production","environment":"x","events":[{}]}',
        b'{"environment":"production","events":[{"a":' + b"9" * 5_000 + b"}]}",
        b'{"environment":"production","events":[]}',
        b'{"environment":"production","events":{}}',
        b'{"events":[{}]}',
        b'{"environment":"bad env","events":[{}]}',
        b'{"environment":"production\\n","events":[{}]}',
        b'{"environment":"production","events":[{}],"tenant_id":"x"}',
        b'{"environment":"production","events":[{}],"project":5}',
        b'{"environment":"production","events":[{}]} trailing',
        b"[" * 100_000,
        b'{"a":' * 100_000,
        b'{"environment":"production","events":[' + b"[" * 5_000 + b"]" * 5_000 + b"]}",
        b'"' + b'\\"' * 200_000,
    ],
)
async def test_bad_structure_is_400(content):
    api = Api(principal(quota=Quota(bytes_per_second=10_000_000)))
    response = await api.post(content=content)
    assert response.status_code == 400, response.text[:200]
    assert response.json()["error"]["retryable"] is False
    assert not api.broker.messages


async def test_brackets_inside_strings_do_not_count_as_nesting():
    api = Api()
    text = '[{"\\' * 500
    response = await api.post(batch({"message": text}))
    assert response.status_code == 202
    assert envelope(api).events[0].data["message"] == text


def nested(depth: int) -> dict:
    event: dict = {}
    node = event
    for _ in range(depth - 1):
        node["a"] = {}
        node = node["a"]
    return event


@pytest.mark.parametrize(
    ("event_json", "reason"),
    [
        ('"text"', "event_not_an_object"),
        ("null", "event_not_an_object"),
        (json.dumps(nested(5)), "too_deeply_nested"),
        ('{"a":1e999}', "number_out_of_range"),
        ('{"a":18446744073709551616}', "number_out_of_range"),
        ('{"a":"x\\u0000"}', "null_byte"),
        ('{"a":[{"b":"\\u0000"}]}', "null_byte"),
        ('{"a\\u0000":1}', "control_character_in_key"),
        ('{"a\\nb":1}', "control_character_in_key"),
        ('{"a":"\\ud800"}', "invalid_unicode"),
        ('{"\\udfff":1}', "invalid_unicode"),
        ('{"":1}', "empty_key"),
        (json.dumps({"k" * 257: 1}), "key_too_long"),
        (json.dumps({f"k{i}": 1 for i in range(11)}), "too_many_fields"),
        (json.dumps({"a": "x" * 600}), "event_too_large"),
        ('{"event_id":"has space"}', "invalid_event_id"),
        ('{"event_id":null}', "invalid_event_id"),
        ('{"event_id":7}', "invalid_event_id"),
        ('{"event_id":"ok\\n"}', "invalid_event_id"),
    ],
)
async def test_invalid_event_rejects_the_whole_batch(event_json, reason):
    api = Api(
        config=settings(max_json_depth=4, max_event_bytes=512),
        limits=IngestionLimits(max_fields_per_event=10),
    )
    response = await api.post(content=raw('{"ok":1},' + event_json))
    assert response.status_code == 422, response.text
    assert response.json()["error"]["details"] == [{"index": 1, "reason": reason}]
    assert not api.broker.messages


async def test_every_invalid_index_is_listed_up_to_a_bound():
    api = Api()
    response = await api.post(batch(*([{"event_id": "same"}] * 3), {"ok": 1}))
    assert response.json()["error"]["details"] == [
        {"index": 1, "reason": "duplicate_event_id"},
        {"index": 2, "reason": "duplicate_event_id"},
    ]
    many = await api.post(content=raw(",".join(["1"] * 400)))
    assert len(many.json()["error"]["details"]) == 100
    assert not api.broker.messages


async def test_client_id_may_not_collide_with_a_derived_id():
    api = Api()
    headers = {"Idempotency-Key": "k"}
    await api.post(batch({"m": 0}), headers=headers)
    derived = envelope(api).events[0].event_id
    response = await api.post(batch({"m": 0}, {"event_id": derived}), headers=headers)
    assert response.status_code == 422 and len(api.broker.messages) == 1


async def test_limits_accept_the_boundary():
    api = Api(config=settings(max_json_depth=4, max_events_per_batch=3))
    assert (await api.post(batch(nested(4), {}, {"k" * 256: 1}))).status_code == 202
    assert (await api.post(batch({}, {}, {}, {}))).status_code == 413


async def test_body_size_limit_and_its_metrics():
    api = Api(config=settings(max_request_bytes=2_000))
    before = sample("logsphere_ingestion_rejected_requests_total", reason="too_large")
    response = await api.post(batch({"m": "x" * 3_000}))
    assert response.status_code == 413 and not api.broker.messages
    assert sample("logsphere_ingestion_rejected_requests_total", reason="too_large") == before + 1


async def test_message_that_grows_past_the_broker_limit_is_refused():
    # Each event stays within its own limit; together they exceed the message limit.
    config = settings(max_request_bytes=400_000, max_events_per_batch=10, max_event_bytes=131_072)
    api = Api(principal(quota=Quota(bytes_per_second=10_000_000)), config=config)
    # Each 5 byte number is written back as about 20 bytes.
    event = '{"a":[' + ",".join(["1e+15"] * 6_000) + "]}"
    body = raw(",".join([event] * 10))
    assert len(body) < config.max_request_bytes
    response = await api.post(content=body)
    assert response.status_code == 413, response.text[:300]
    assert not api.broker.messages


async def test_largest_ordinary_batch_fits_the_broker_limit():
    config = settings(max_request_bytes=200_000)
    api = Api(config=config)
    events = [{"m": "x" * 360} for _ in range(500)]
    body = json.dumps(batch(*events), separators=(",", ":")).encode()
    assert 180_000 < len(body) <= 200_000
    assert (await api.post(content=body)).status_code == 202
    assert len(api.broker.messages[0][1]) <= broker_message_limit(config)


async def test_compressed_bodies_are_refused():
    response = await Api().post(headers={"Content-Encoding": "gzip"})
    assert response.status_code == 400


# ---- Quotas ---------------------------------------------------------------------


def quota(**values) -> Quota:
    base = {
        "requests_per_second": 1_000,
        "events_per_second": 1_000,
        "bytes_per_second": 1_000_000,
        "burst_seconds": 1,
    }
    return Quota(**{**base, **values})


@pytest.mark.parametrize(
    ("limits_name", "values", "events", "allowed"),
    [
        ("requests", {"requests_per_second": 0.001, "burst_seconds": 2_000}, 1, 2),
        ("events", {"events_per_second": 0.001, "burst_seconds": 5_000}, 2, 2),
        ("bytes", {"bytes_per_second": 0.001, "burst_seconds": 200_000}, 1, 3),
    ],
)
async def test_tenant_quotas_return_429_with_the_limit(limits_name, values, events, allowed):
    api = Api(
        principal(quota=quota(**values)), limits=IngestionLimits(key_request_fraction=1_000)
    )
    body = batch(*[{"m": 1}] * events)
    codes = []
    for _ in range(allowed + 2):
        response = await api.post(body)
        codes.append(response.status_code)
    assert codes == [202] * allowed + [429, 429], codes
    assert response.json()["error"]["details"] == {"limit": limits_name}
    assert int(response.headers["retry-after"]) >= 1
    assert len(api.broker.messages) == allowed


async def test_batch_larger_than_the_burst_is_413_not_endless_429():
    api = Api(principal(quota=quota(events_per_second=2)))
    assert (await api.post(batch({}, {}, {}))).status_code == 413
    small = Api(principal(quota=quota(bytes_per_second=10)))
    assert (await small.post()).status_code == 413


async def test_suspended_quota_is_429():
    api = Api(principal(quota=quota(requests_per_second=0)))
    assert (await api.post()).status_code == 429


async def test_one_key_cannot_use_the_whole_tenant_request_rate():
    tenant = uuid.uuid4()
    limit = quota(requests_per_second=0.001, burst_seconds=10_000)
    a = principal(tenant_id=tenant, quota=limit)
    b = principal(tenant_id=tenant, quota=limit)
    stranger = principal(quota=limit)
    api = Api(a, second=b, stranger=stranger, limits=IngestionLimits(key_request_fraction=0.8))
    first = [(await api.post()).status_code for _ in range(10)]
    assert first.count(202) == 8
    assert (await api.post()).json()["error"]["details"] == {"limit": "key_requests"}
    second = [(await api.post(token="second")).status_code for _ in range(4)]
    assert second == [202, 202, 429, 429]  # the tenant total is 10
    assert (await api.post(token="stranger")).status_code == 202


async def test_concurrent_requests_cannot_exceed_the_quota():
    api = Api(
        principal(quota=quota(requests_per_second=0.001, burst_seconds=5_000)),
        limits=IngestionLimits(key_request_fraction=1),
    )
    responses = await asyncio.gather(*(api.post() for _ in range(30)))
    assert sorted(r.status_code for r in responses) == [202] * 5 + [429] * 25


@pytest.mark.parametrize("hang", [False, True])
async def test_limiter_outage_falls_back_to_a_reduced_local_limit(hang):
    limiter = DeadLimiter(hang=hang)
    who = principal(quota=quota(requests_per_second=0.01, burst_seconds=2_000))
    api = Api(
        who,
        limiter=limiter,
        limits=IngestionLimits(
            fallback_rate_fraction=0.25, key_request_fraction=1, limiter_timeout_seconds=0.05
        ),
    )
    before = sample("logsphere_ingestion_rate_limiter_fallback_total")
    codes = [(await api.post()).status_code for _ in range(8)]
    assert codes == [202] * 5 + [429] * 3  # a quarter of the burst of 20
    assert limiter.calls < 8  # the dead limiter is not retried for every request
    assert sample("logsphere_ingestion_rate_limiter_fallback_total") > before


async def test_fallback_still_admits_a_full_batch():
    api = Api(
        principal(quota=quota(events_per_second=500)),
        limiter=DeadLimiter(),
        config=settings(max_events_per_batch=500),
    )
    assert (await api.post(batch(*[{}] * 500))).status_code == 202


# ---- Broker failures and backpressure ------------------------------------------


@pytest.mark.parametrize(
    "error",
    [BrokerUnavailable("internal host kafka-1:9092"), RuntimeError(CANARY), OSError(CANARY)],
)
async def test_publish_failure_is_503_without_internals(error):
    api = Api()
    api.broker.error = error
    before = sample("logsphere_ingestion_events_total", outcome="rejected")
    response = await api.post()
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "INGESTION_UNAVAILABLE"
    assert response.json()["error"]["retryable"] is True
    assert "retry-after" in response.headers
    assert "kafka-1" not in response.text and CANARY not in response.text
    assert sample("logsphere_ingestion_events_total", outcome="rejected") == before + 1


async def test_no_success_before_the_publish_completes():
    api = Api()
    api.broker.gate = asyncio.Event()
    task = asyncio.create_task(api.post())
    while api.broker.waiting == 0:
        await asyncio.sleep(0.005)
    assert not task.done()
    api.broker.gate.set()
    assert (await task).status_code == 202


async def test_publish_timeout_is_503():
    api = Api(limits=IngestionLimits(publish_timeout_seconds=0.05))
    api.broker.gate = asyncio.Event()
    response = await api.post()
    assert response.status_code == 503 and not api.broker.messages
    assert api.broker.waiting == 0


async def test_in_flight_cap_sheds_load_and_recovers():
    api = Api(limits=IngestionLimits(max_in_flight=3))
    api.broker.gate = asyncio.Event()
    held = [asyncio.create_task(api.post()) for _ in range(3)]
    while api.broker.waiting < 3:
        await asyncio.sleep(0.005)
    extra = await asyncio.gather(*(api.post() for _ in range(5)))
    assert [r.status_code for r in extra] == [503] * 5
    assert extra[0].json()["error"]["code"] == "INGESTION_OVERLOADED"
    assert extra[0].headers["retry-after"] == "1"
    assert extra[0].headers["x-request-id"] == extra[0].json()["request_id"]
    assert api.verifier.calls == 3
    async with api.client() as client:
        assert (await client.get("/health/live")).status_code == 200
    api.broker.gate.set()
    assert [r.status_code for r in await asyncio.gather(*held)] == [202] * 3
    assert (await api.post()).status_code == 202


async def test_slow_body_is_cut_off_and_frees_its_slot():
    api = Api(limits=IngestionLimits(max_in_flight=1, body_timeout_seconds=0.1))

    async def stalled():
        yield b'{"environment":"production",'
        await asyncio.sleep(3_600)

    before = sample("logsphere_ingestion_rejected_requests_total", reason="body_incomplete")
    response = await asyncio.wait_for(api.post(content=stalled()), 5)
    assert response.status_code == 503 and not api.broker.messages
    after = sample("logsphere_ingestion_rejected_requests_total", reason="body_incomplete")
    assert after == before + 1
    assert (await api.post()).status_code == 202


async def test_logs_and_errors_never_contain_tokens_or_event_data():
    api = Api()
    api.broker.error = RuntimeError(CANARY)
    with structlog.testing.capture_logs() as logs:
        responses = [
            await api.post(batch({"password": CANARY})),
            await api.post(batch({CANARY: "\x00"})),
            await api.post(content=b'{"' + CANARY.encode()),
            await api.post(token="wrong-" + CANARY),
        ]
    assert logs
    assert CANARY not in json.dumps(logs, default=str)
    assert all(CANARY not in r.text for r in responses)


async def test_metric_labels_are_bounded():
    api = Api()
    await api.post(token="nope")
    async with api.client() as client:
        text = (await client.get("/metrics")).text
    lines = [line for line in text.splitlines() if line.startswith("logsphere_ingestion")]
    assert lines
    assert str(api.who.tenant_id) not in text and str(api.who.project_id) not in text
