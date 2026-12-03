"""Configuration, the wire protocol, batching, queue bounds and serialization."""

import json
import math
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from uuid import UUID

import httpx
import pytest

from logsphere_sdk import LogSphereClient
from tests.sdk.fakes import KEY, URL, Clock, Server, wake

EVENT_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


# --- configuration ------------------------------------------------------------


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://logs.example.com",
        "http://127.0.0.1.evil.com",
        "http://localhost.evil.com",
        "http://10.0.0.5:8000",
        "ftp://localhost",
        "localhost:8000",
        "https://user:pw@logs.example.com",
        "https://logs.example.com?x=1",
        "",
    ],
)
def test_unsafe_endpoints_are_refused_without_echoing_the_key(endpoint):
    with pytest.raises(ValueError) as caught:
        LogSphereClient(KEY, endpoint)
    assert KEY not in str(caught.value) and "user:pw" not in str(caught.value)


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://localhost:8000",
        "http://127.0.0.1",
        "http://127.8.8.8:1",
        "http://[::1]:8000",
        "https://logs.example.com/base/",
    ],
)
def test_local_http_and_https_are_allowed(endpoint):
    LogSphereClient(KEY, endpoint).close()


def test_plain_http_needs_an_explicit_opt_in_and_local_http_ignores_proxies():
    LogSphereClient(KEY, "http://logs.internal", allow_insecure_http=True).close()
    assert LogSphereClient(KEY, "http://localhost")._trust_env is False
    assert LogSphereClient(KEY, URL)._trust_env is True


@pytest.mark.parametrize(
    "options",
    [
        {"api_key": ""},
        {"api_key": f"{KEY}\nX-Evil: 1"},
        {"api_key": f" {KEY}"},
        {"environment": "has space"},
        {"overflow": "block"},
        {"max_batch_events": 501},
        {"max_batch_events": 0},
        {"max_batch_bytes": 1_048_577},
        {"max_batch_bytes": 1000},
        {"max_event_bytes": 65_537},
        {"max_queue_bytes": 100},
        {"max_queue_events": 0},
        {"max_attempts": 0},
        {"flush_interval": 0},
        {"max_retry_seconds": math.inf},
        {"shutdown_timeout": -1},
    ],
)
def test_bad_configuration_is_rejected(options):
    values = {"api_key": KEY, "endpoint": URL} | options
    with pytest.raises(ValueError) as caught:
        LogSphereClient(**values)
    assert "canarySECRET" not in str(caught.value)


# --- protocol and batching ----------------------------------------------------


def test_request_follows_the_ingestion_protocol(build):
    server = Server()
    project = UUID(int=7)
    client = build(server, environment="staging", project=str(project), service="orders")
    assert client.info("created", order_id="ORD-1", message="attribute named message")
    assert client.log("ERROR", "failed", trace_id="abc", service="payments")
    assert client.flush(timeout=5)
    (request,) = server.requests
    assert request.method == "POST" and str(request.url) == f"{URL}/v1/ingest/logs"
    assert request.headers["authorization"] == f"Bearer {KEY}"
    assert request.headers["content-type"] == "application/json"
    assert EVENT_ID.fullmatch(request.headers["idempotency-key"])
    body = json.loads(request.content)
    assert body["environment"] == "staging" and body["project"] == str(project)
    first, second = body["events"]
    assert first["level"] == "INFO" and first["message"] == "created"
    assert first["service"] == "orders" and second["service"] == "payments"
    assert first["attributes"] == {"order_id": "ORD-1", "message": "attribute named message"}
    assert second["trace_id"] == "abc"
    assert datetime.fromisoformat(first["timestamp"]).tzinfo is not None
    assert EVENT_ID.fullmatch(first["event_id"]) and first["event_id"] != second["event_id"]
    stats = client.stats()
    assert (stats.enqueued, stats.sent, stats.batches_sent, stats.dropped_total) == (2, 2, 1, 0)
    assert (stats.queued, stats.queued_bytes, stats.in_flight) == (0, 0, 0)


def test_project_is_omitted_unless_configured_and_event_ids_are_respected(build):
    server = Server()
    client = build(server)
    original = {"event_id": "my-id:1", "message": "a"}
    client.emit(original)
    client.emit({"event_id": "not valid!", "message": "b"})
    client.emit({"event_id": 42, "message": "c", "timestamp": "custom", "custom": 1})
    assert client.flush(timeout=5)
    body = server.bodies()[0]
    assert "project" not in body and original == {"event_id": "my-id:1", "message": "a"}
    a, b, c = body["events"]
    assert a["event_id"] == "my-id:1"
    assert b["original_event_id"] == "not valid!" and EVENT_ID.fullmatch(b["event_id"])
    assert c["original_event_id"] == 42 and c["timestamp"] == "custom" and c["custom"] == 1


def test_full_batches_are_sent_without_a_flush(build):
    server = Server()
    client = build(server, max_batch_events=3)
    for i in range(7):
        client.info(str(i))
    server.wait_requests(2)
    assert client.stats().queued == 1
    assert client.flush(timeout=5)
    assert [len(b["events"]) for b in server.bodies()] == [3, 3, 1]
    assert [e["message"] for e in server.accepted] == [str(i) for i in range(7)]
    assert len(set(server.keys())) == 3


def test_batches_stay_within_the_byte_limit(build):
    server = Server()
    client = build(server, max_event_bytes=1024, max_batch_bytes=2048)
    for i in range(20):
        client.info("x" * 500, n=i)
    assert client.flush(timeout=5)
    sizes = [len(r.content) for r in server.requests]
    assert len(sizes) > 5 and max(sizes) <= 2048
    assert [e["attributes"]["n"] for e in server.accepted] == list(range(20))


def test_default_batches_respect_server_request_and_event_limits(build):
    server = Server()
    client = build(server)
    for _ in range(100):
        client.info("é" * 200_000)
    assert client.flush(timeout=30)
    assert all(len(r.content) <= 1_048_576 for r in server.requests)
    assert len(server.accepted) == 100
    assert all(len(json.dumps(e, separators=(",", ":"))) <= 65_536 for e in server.accepted)
    assert client.stats().truncated == 100


def test_a_partial_batch_is_sent_when_the_flush_interval_passes(build):
    server, clock = Server(), Clock()
    client = build(server, flush_interval=5, clock=clock, sleep=clock.sleep)
    client.info("a")
    clock.now += 4.9
    client.info("b")
    wake(client)
    assert client.stats().queued == 2 and not server.requests
    clock.now += 0.2
    wake(client)
    server.wait_requests(1)
    assert [e["message"] for e in server.bodies()[0]["events"]] == ["a", "b"]


def test_one_sender_thread_does_all_requests(build):
    server = Server()
    client = build(server, max_batch_events=1)
    for i in range(5):
        client.info(str(i))
    assert client.flush(timeout=5)
    assert len(server.threads) == 1 and threading.get_ident() not in server.threads


# --- bounded queue ------------------------------------------------------------


def blocked_client(build, **options):
    """A client whose sender is stuck sending the first event."""
    server = Server()
    server.open.clear()
    client = build(server, max_batch_events=1, **options)
    assert client.info("first")
    server.wait_requests(1)
    return client, server


@pytest.mark.parametrize(
    "policy,kept", [("drop_newest", ["0", "1", "2"]), ("drop_oldest", ["7", "8", "9"])]
)
def test_overflow_policy_and_drop_counter(build, policy, kept):
    client, server = blocked_client(build, max_queue_events=3, overflow=policy)
    results = [client.info(str(i)) for i in range(10)]
    stats = client.stats()
    assert stats.queued == 3 and stats.in_flight == 1
    assert stats.dropped["queue_full"] == 7 and stats.dropped_total == 7
    assert results.count(True) == (3 if policy == "drop_newest" else 10)
    server.open.set()
    client.flush(timeout=5)
    assert [e["message"] for e in server.accepted] == ["first", *kept]


@pytest.mark.parametrize("policy", ["drop_newest", "drop_oldest"])
def test_queue_is_bounded_in_bytes(build, policy):
    client, _ = blocked_client(
        build, max_event_bytes=1024, max_queue_bytes=3000, overflow=policy
    )
    accepted = 0
    for i in range(50):
        accepted += client.info("y" * (100 + i * 10))
        assert client.stats().queued_bytes <= 3000
    stats = client.stats()
    assert stats.queued + stats.dropped["queue_full"] == 50  # every loss is counted
    assert 0 < stats.queued < 15 and stats.dropped_total == stats.dropped["queue_full"]
    assert accepted == (stats.queued if policy == "drop_newest" else 50)


def test_logging_does_not_wait_for_a_stuck_server(build):
    client, server = blocked_client(build, max_queue_events=100)
    for i in range(2000):
        client.info(str(i))
    assert not server.open.is_set()  # every call returned while the request hung
    assert client.stats().queued == 100


def test_flush_gives_up_at_its_timeout(build):
    client, server = blocked_client(build)
    assert client.flush(timeout=0.05) is False
    server.open.set()
    assert client.flush(timeout=5) is True


def test_flush_reports_events_lost_by_overflow(build):
    client, server = blocked_client(build, max_queue_events=1, overflow="drop_oldest")
    client.info("a")
    outcome: list[bool] = []
    waiter = threading.Thread(target=lambda: outcome.append(client.flush(timeout=10)))
    waiter.start()
    while not client._flush_seq:  # the flush has registered what it waits for
        waiter.join(0.001)
    client.info("b")  # evicts "a", which the flush was waiting for
    server.open.set()
    waiter.join(10)
    assert outcome == [False]


# --- serialization ------------------------------------------------------------


class Colour(Enum):
    RED = "red"


@dataclass
class Order:
    id: int
    total: Decimal


class Unprintable:
    def __str__(self):
        raise RuntimeError("no")


def test_values_that_json_cannot_hold_are_converted(build):
    server = Server()
    client = build(server)
    cycle: dict = {}
    cycle["self"] = cycle
    shared = [1]
    deep: dict = {}
    node = deep
    for _ in range(100):
        node["d"] = {}
        node = node["d"]
    at = datetime(2026, 1, 2, tzinfo=timezone.utc)
    assert client.info(
        "values",
        at=at,
        uid=UUID(int=1),
        money=Decimal("1.50"),
        colour=Colour.RED,
        order=Order(1, Decimal(2)),
        raw=b"ab\xff",
        nan=math.nan,
        inf=-math.inf,
        surrogate="a\ud800b",
        big=2**100,
        enormous=10**10_000,
        tags={"x"},
        pair=(1, None, True),
        cycle=cycle,
        shared=[shared, shared],
        deep=deep,
        error=ValueError("boom"),
        bad=Unprintable(),
        keys={1: "a", (2, 3): "b"},
        endless=range(10**12),
    )
    assert client.flush(timeout=5)

    def reject(constant):
        raise AssertionError(f"invalid JSON constant {constant}")

    text = server.requests[0].content.decode("utf-8")
    values = json.loads(text, parse_constant=reject)["events"][0]["attributes"]
    assert values["at"] == at.isoformat()
    assert values["uid"] == str(UUID(int=1)) and values["money"] == "1.50"
    assert values["colour"] == "red" and values["order"] == {"id": 1, "total": "2"}
    assert values["raw"] == "ab�"
    assert (values["nan"], values["inf"]) == ("nan", "-inf")
    assert values["surrogate"] == "a?b"
    assert values["big"] == str(2**100) and values["enormous"] == "<huge integer>"
    assert values["tags"] == ["x"] and values["pair"] == [1, None, True]
    assert values["cycle"] == {"self": "[CIRCULAR]"}
    assert values["shared"] == [[1], [1]]
    assert "[TRUNCATED]" in json.dumps(values["deep"])
    assert values["error"] == "ValueError: boom"
    assert values["bad"] == "<unserializable Unprintable>"
    assert values["keys"] == {"1": "a", "(2, 3)": "b"}


def _depth(value) -> int:
    if isinstance(value, dict):
        return 1 + max(map(_depth, value.values()), default=0)
    if isinstance(value, list):
        return 1 + max(map(_depth, value), default=0)
    return 0


def test_nesting_stays_below_the_server_limit(build):
    server = Server()
    client = build(server)
    deep: list = []
    for _ in range(5000):
        deep = [deep]
    assert client.info("deep", deep=deep)
    assert client.flush(timeout=5)
    # Request object and events array wrap the event; the server limit is 16.
    assert _depth(server.bodies()[0]) <= 16


def test_a_huge_structure_is_cut_instead_of_walked(build):
    server = Server()
    client = build(server)
    assert client.info("many", items=list(range(1_000_000)), text=["z" * 60_000] * 1000)
    assert client.flush(timeout=5)
    assert len(server.requests[0].content) < 70_000


def test_a_large_value_listed_first_does_not_erase_identity_or_message(build):
    server = Server()
    client = build(server)
    client.emit(
        {
            "blob": ["z" * 60_000] * 10,
            "event_id": "keep-me",
            "level": "ERROR",
            "message": "still here",
        }
    )
    assert client.flush(timeout=5)
    event = server.accepted[0]
    assert (event["event_id"], event["level"], event["message"]) == (
        "keep-me",
        "ERROR",
        "still here",
    )


def test_oversize_events_are_shortened_and_marked(build):
    server = Server()
    client = build(server, max_event_bytes=2048)
    client.log("ERROR", "m" * 10_000, trace_id="t1", attributes={"blob": "b" * 10_000})
    assert client.flush(timeout=5)
    event = server.accepted[0]
    assert event["logsphere_truncated"] is True and "attributes" not in event
    assert event["level"] == "ERROR" and event["trace_id"] == "t1"
    assert event["message"].startswith("m" * 100) and client.stats().truncated == 1


def test_events_that_cannot_be_shortened_or_read_are_dropped_and_counted(build):
    class Hostile(dict):
        def items(self):
            raise RuntimeError("no")

    server = Server()
    client = build(server, max_event_bytes=512)
    long = "é" * 128
    assert client.emit({"level": long, "service": long, "trace_id": long, "x": "y" * 600}) is False
    assert client.emit(Hostile(a=1)) is False
    assert client.emit(["not", "a", "mapping"]) is False
    assert client.emit(None) is False
    assert client.stats().dropped["oversize"] == 1
    assert client.stats().dropped["invalid"] == 3
    assert client.stats().enqueued == 0


def test_later_mutation_does_not_change_a_queued_event(build):
    server = Server()
    client = build(server)
    items = [1]
    client.info("x", items=items)
    items.append(2)
    assert client.flush(timeout=5)
    assert server.accepted[0]["attributes"]["items"] == [1]


def test_custom_transport_protocol_is_plain_httpx(build):
    assert isinstance(build()._transport, httpx.MockTransport)
