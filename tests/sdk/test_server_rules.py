"""One bad event must not cost its batch: the server validates all or nothing.

`problem` restates the server's per event content rules independently of the SDK.
The real ingestion app is exercised by tests/review/test_sdk_ingestion_seam.py.
"""

import json
import math
import random
import re
from uuid import UUID

import httpx
import pytest

from logsphere_sdk import LogSphereClient
from tests.sdk.fakes import KEY, URL, Server

CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def problem(event: dict) -> str | None:
    fields = 0
    stack = [(event, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (dict, list)):
            if depth > 16:
                return "depth"
            if isinstance(value, dict):
                fields += len(value)
                for key in value:
                    if not key or len(key) > 256 or CONTROL.search(key):
                        return f"key {key[:20]!r} {len(key)}"
                    key.encode("utf-8")
                value = list(value.values())
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if "\x00" in value:
                return "null byte"
            value.encode("utf-8")
        elif isinstance(value, float) and not math.isfinite(value):
            return "float"
        elif isinstance(value, int) and not -(2**63) <= value <= 2**64 - 1:
            return "integer"
    if fields > 1000:
        return f"{fields} fields"
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", event["event_id"]):
        return "event_id"
    if len(json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode()) > 65_536:
        return "size"
    return None


def delivered(build, *events, **options) -> list[dict]:
    server = Server()
    client = build(server, **options)
    for event in events:
        assert client.emit(event), client.stats()
    assert client.flush(timeout=10)
    for event in server.accepted:
        assert problem(event) is None
    return server.accepted


# --- events are made acceptable ------------------------------------------------


def test_null_characters_are_replaced_everywhere(build):
    (event,) = delivered(
        build,
        {"message": "a\x00b", "list": ["\x00"], "k\x00": b"\x00", "event_id": "x\x00"},
        service="svc\x00",
    )
    assert event["message"] == "a�b" and event["list"] == ["�"]
    assert event["k_"] == "�" and event["service"] == "svc�"
    assert event["original_event_id"] == "x�"


def test_keys_are_made_legal_and_no_value_is_lost(build):
    attributes = {
        "": 1,
        "_empty": 2,
        "a\nb": 3,
        "a\tb": 4,
        "a_b": 5,
        "k" * 300: 6,
        "k" * 400: 7,
        "k" * 256: 8,
        "\x7f": 9,
        "\ud800": 10,
        "?": 11,
        1: 12,
        "1": 13,
    }
    (event,) = delivered(build, {"message": "m", "attributes": attributes})
    out = event["attributes"]
    assert sorted(out.values()) == list(range(1, 14))
    assert out["k" * 256] == 8
    assert max(map(len, out)) == 256


@pytest.mark.parametrize("name", ["message", "level", "event_id", "logsphere_truncated"])
def test_a_key_that_turns_into_a_reserved_name_does_not_replace_it(build, name):
    class Key:
        def __str__(self):
            return name

    event = {"event_id": "id-1", "level": "INFO", "message": "real", Key(): "impostor"}
    (sent,) = delivered(build, event)
    assert sent["message"] == "real" and sent["event_id"] == "id-1"
    assert "impostor" in sent.values()


@pytest.mark.parametrize(
    "event",
    [
        {"attributes": {f"k{i}": i for i in range(1100)}},
        {"attributes": [{"a": 1, "b": 2} for _ in range(2000)]},
        {f"k{i}": i for i in range(5000)},
        {"message": {f"m{i}": i for i in range(3000)}, "service": {"a": 1}},
        {"attributes": {f"k{i}": {"x": {"y": i}} for i in range(600)}},
    ],
    ids=["flat", "in-list", "top-level", "huge-message", "nested"],
)
def test_the_field_limit_counts_every_level_and_keeps_identity(build, event):
    event = event | {"event_id": "keep", "trace_id": "t"}
    # An invalid timestamp type and a client service make the SDK add its own fields.
    (sent,) = delivered(build, event, service="svc")
    assert sent["event_id"] == "keep" and sent["trace_id"] == "t"
    assert sent["logsphere_truncated"] is True
    assert "timestamp" in sent


def test_events_under_the_limits_are_not_changed_or_marked(build):
    attributes = {f"k{i}": i for i in range(900)} | {"k" * 256: "x"}
    (event,) = delivered(build, {"message": "m", "attributes": attributes})
    assert event["attributes"] == attributes and "logsphere_truncated" not in event


def test_random_hostile_events_always_satisfy_the_rules(build):
    generator = random.Random(7)
    alphabet = ["a", "_", "~", "\x00", "\n", "\x7f", "\ud800", "é", "\U0001f600"]

    def text():
        return "".join(generator.choices(alphabet, k=generator.choice([0, 1, 3, 300, 2000])))

    def value(depth):
        kind = generator.randrange(7 if depth < 20 else 4)
        if kind == 0:
            return text()
        if kind == 1:
            return generator.choice([math.nan, math.inf, 2**200, -(2**63) - 1, None, True])
        if kind == 2:
            return generator.random()
        if kind == 3:
            return generator.randrange(-100, 100)
        if kind in (4, 5):
            return {text(): value(depth + 1) for _ in range(generator.randrange(6))}
        return [value(depth + 1) for _ in range(generator.randrange(4))]

    events = [
        {text(): value(2) for _ in range(8)} | {"event_id": text(), "message": value(2)}
        for _ in range(150)
    ]
    assert len(delivered(build, *events)) == 150


def test_project_must_be_a_uuid():
    with pytest.raises(ValueError):
        LogSphereClient(KEY, URL, project="project_123")
    LogSphereClient(KEY, URL, project=str(UUID(int=1))).close()


def test_repeated_event_ids_go_in_separate_batches(build):
    server = Server()
    client = build(server)
    for event_id, message in [("a", "1"), ("b", "2"), ("a", "3"), ("c", "4"), ("a", "5")]:
        client.emit({"event_id": event_id, "message": message})
    assert client.flush(timeout=5)
    batches = [[e["message"] for e in body["events"]] for body in server.bodies()]
    assert batches == [["1", "2"], ["3", "4"], ["5"]]
    assert client.stats().sent == 5


# --- 422 ------------------------------------------------------------------------


def unprocessable(*indexes) -> httpx.Response:
    details = [{"index": i, "reason": "null_byte"} for i in indexes]
    return httpx.Response(422, json={"error": {"code": "INVALID_EVENT", "details": details}})


def refuse(*bad: str, per_answer: int = 100):
    """A server that names the positions of the unwanted messages."""

    def answer(body):
        found = [i for i, e in enumerate(body["events"]) if e["message"] in bad]
        return unprocessable(*found[:per_answer]) if found else 202

    return answer


def send(build, server, count, **options):
    client = build(server, **options)
    for i in range(count):
        client.info(str(i))
    return client, client.flush(timeout=10)


def test_422_drops_only_the_named_events_and_resends_the_rest(build):
    server = Server(default=refuse("2", "5"))
    client, complete = send(build, server, 8)
    assert complete is False
    assert [e["message"] for e in server.accepted] == ["0", "1", "3", "4", "6", "7"]
    assert len(server.requests) == 2
    assert server.keys()[0] != server.keys()[1]  # new content, new key
    assert server.bodies()[0]["events"][0] == server.bodies()[1]["events"][0]  # same ids
    stats = client.stats()
    assert (stats.sent, stats.dropped["rejected"], stats.in_flight) == (6, 2, 0)
    assert client.flush(timeout=5) is True


def test_a_resent_batch_keeps_its_new_key_across_retries(build):
    server = Server(unprocessable(0), 503, 202)
    client, _ = send(build, server, 3, backoff_base=0.01)
    first, second, third = server.keys()
    assert first != second == third
    assert client.stats().sent == 2


def test_several_rounds_are_followed(build):
    server = Server(default=refuse("1", "3", "5", per_answer=1))
    client, _ = send(build, server, 7)
    assert [e["message"] for e in server.accepted] == ["0", "2", "4", "6"]
    assert len(server.requests) == 4 and client.stats().dropped["rejected"] == 3


def test_rounds_are_bounded(build):
    server = Server(default=lambda body: unprocessable(0))
    client, complete = send(build, server, 50)
    assert complete is False
    assert len(server.requests) == 9  # the first attempt and eight resends
    stats = client.stats()
    assert (stats.sent, stats.dropped["rejected"], stats.in_flight) == (0, 50, 0)


def test_all_events_named_means_nothing_is_resent(build):
    server = Server(unprocessable(0, 1, 2))
    client, _ = send(build, server, 3)
    assert len(server.requests) == 1 and client.stats().dropped["rejected"] == 3


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(422),
        httpx.Response(422, content=b"not json"),
        httpx.Response(422, content=b"[" * 100_000),
        httpx.Response(422, json=[1]),
        httpx.Response(422, json={"error": {"code": "INVALID_EVENT"}}),
        httpx.Response(422, json={"error": {"details": []}}),
        httpx.Response(422, json={"error": {"details": "0"}}),
        httpx.Response(422, json={"error": {"details": [0]}}),
        httpx.Response(422, json={"error": {"details": [{"index": "0"}]}}),
        httpx.Response(422, json={"error": {"details": [{"index": True}]}}),
        httpx.Response(422, json={"error": {"details": [{"index": 1.0}]}}),
        httpx.Response(422, json={"error": {"details": [{"index": [0]}]}}),
        httpx.Response(422, json={"error": {"details": [{"index": -1}]}}),
        httpx.Response(422, json={"error": {"details": [{"index": 0}, {"index": 3}]}}),
        httpx.Response(400, json={"error": {"details": [{"index": 0}]}}),
    ],
)
def test_an_unusable_answer_drops_the_batch_without_resending(build, answer):
    server = Server(answer)
    client, complete = send(build, server, 3)
    assert complete is False and len(server.requests) == 1
    stats = client.stats()
    assert (stats.dropped["rejected"], stats.in_flight) == (3, 0)
    assert stats.dropped["internal"] == 0
