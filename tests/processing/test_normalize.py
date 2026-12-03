import json
import random
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from logsphere.contracts.models import FieldMapping, Severity
from logsphere.processing.normalize import (
    MAX_ATTRIBUTES_BYTES,
    MAX_MESSAGE,
    MAX_RAW_EVENT,
    normalize_envelope,
    normalize_event,
)
from logsphere.processing.timestamps import parse_timestamp
from logsphere.storage.sqlite import SqliteLogStore
from tests.processing.fakes import NOW, envelope

CANARY = "canary-s3cret-value"
TENANT, PROJECT = uuid4(), uuid4()
LATER = NOW + timedelta(seconds=30)


def normalize(data, mapping=None, ingested_at=LATER, **changes):
    item = envelope(TENANT, PROJECT, data, **changes)
    return normalize_event(item, item.events[0], mapping, ingested_at=ingested_at)


def everything(event) -> str:
    return json.dumps(event.model_dump(mode="json"), ensure_ascii=False)


def test_default_parser_reads_common_names_and_keeps_unknown_fields():
    event = normalize(
        {
            "@timestamp": "2026-11-30T10:00:00Z",
            "severity": "warning",
            "msg": "Payment failed",
            "service": {"name": "payment-service", "version": "2"},
            "traceId": "t-1",
            "span_id": "s-1",
            "requestId": "r-1",
            "order_id": "ORD-101",
            "tenant_id": "someone-else",
        }
    )
    assert event.timestamp == datetime(2026, 11, 30, 10, tzinfo=timezone.utc)
    assert (event.level, event.level_original) == (Severity.WARN, "warning")
    assert (event.message, event.service) == ("Payment failed", "payment-service")
    assert (event.trace_id, event.span_id, event.request_id) == ("t-1", "s-1", "r-1")
    assert event.attributes == {
        "service": {"version": "2"}, "order_id": "ORD-101", "tenant_id": "someone-else"
    }
    assert (event.tenant_id, event.project_id) == (TENANT, PROJECT)
    assert event.received_at == NOW and event.expires_at == NOW + timedelta(days=7)
    assert json.loads(event.raw_event)["msg"] == "Payment failed"


def test_custom_mapping_with_nested_paths_defaults_and_literal_dotted_keys():
    mapping = FieldMapping(
        version=3,
        fields={
            "timestamp": "meta.when",
            "level": "log_type",
            "message": "payload.items.0.text",
            "service": "app.name",
            "trace_id": "ctx.trace",
            "span_id": "nowhere",
            "unknown_canonical": "x",
        },
        defaults={"service": "fallback-svc", "span_id": "no-span", "request_id": "no-request"},
    )
    event = normalize(
        {
            "meta": {"when": 1764496800},
            "log_type": "SEVERE",
            "payload": {"items": [{"text": "from list"}]},
            "app.name": "literal-dotted",
            "ctx": {"trace": "abc", "other": 1},
            "message": "not mapped, so it stays an attribute",
        },
        mapping,
    )
    assert event.timestamp == datetime(2025, 11, 30, 10, tzinfo=timezone.utc)
    assert event.level is Severity.ERROR
    assert event.message == "from list" and event.service == "literal-dotted"
    assert event.trace_id == "abc" and event.span_id == "no-span"
    assert event.request_id == "no-request"
    assert event.attributes["ctx"] == {"other": 1}
    assert event.attributes["message"] == "not mapped, so it stays an attribute"
    assert "meta" not in event.attributes
    defaulted = normalize({}, mapping)
    assert defaulted.service == "fallback-svc" and defaulted.message == ""


def test_mapped_value_of_the_wrong_type_uses_the_default_and_is_preserved():
    mapping = FieldMapping(version=1, fields={"message": "m"}, defaults={"message": "default"})
    event = normalize({"m": {"nested": 1}}, mapping)
    assert event.message == "default" and event.attributes["m"] == {"nested": 1}


def test_unusable_default_candidate_moves_on_to_the_next_name():
    event = normalize({"message": ["a"], "msg": "second", "log": {"level": "error"}})
    assert event.message == "second" and event.level is Severity.ERROR
    assert event.attributes["message"] == ["a"]


@pytest.mark.parametrize(
    ("original", "level"),
    [
        ("TRACE", "TRACE"), ("finest", "TRACE"), ("Debug", "DEBUG"), ("INFO", "INFO"),
        ("information", "INFO"), ("warn", "WARN"), ("WARNING", "WARN"), ("error", "ERROR"),
        ("Severe", "ERROR"), ("fatal", "FATAL"), ("CRITICAL", "FATAL"), (" error ", "ERROR"),
        ("loud", "UNKNOWN"), (30, "UNKNOWN"), ("", "UNKNOWN"),
    ],
)
def test_severity_aliases_and_unknown_levels_keep_the_original(original, level):
    event = normalize({"level": original})
    assert event.level == level
    assert event.level_original == str(original)


@pytest.mark.parametrize(
    "value",
    [
        "2026-11-30T10:00:00.250Z", "2026-11-30T15:30:00.250+05:30", "2026-11-30 10:00:00,250",
        "2026-11-30T10:00:00.250000999Z", 1796032800.25, 1796032800250, "1796032800.25",
        "1796032800250",
    ],
)
def test_timestamp_formats(value):
    assert parse_timestamp(value, NOW) == datetime(2026, 11, 30, 10, 0, 0, 250000, timezone.utc)


@pytest.mark.parametrize(
    "value",
    [
        "yesterday", "", "2026-13-40T00:00:00Z", True, 0, -5, 12, 10**30, 1e300, float("nan"),
        float("inf"), "1999-12-31T23:59:59Z", "2026-12-02T00:00:00Z", "0001-01-01T00:00:00+14:00",
        "9999-12-31T23:59:59-14:00", "9" * 5000, {"a": 1}, [1796032800],
    ],
)
def test_invalid_or_absurd_timestamps_fall_back_and_are_marked(value):
    assert parse_timestamp(value, NOW) is None
    event = normalize({"timestamp": value, "message": "m"})
    assert event.timestamp == NOW
    if not (isinstance(value, float) and value != value):
        assert "timestamp" in event.attributes
    assert event.attributes["_logsphere"]["timestamp_invalid"] is True


def test_missing_timestamp_is_not_marked_and_customers_cannot_forge_marks():
    event = normalize({"message": "m", "_logsphere": {"truncated": True}})
    assert event.timestamp == NOW
    assert "_logsphere" not in event.attributes
    assert event.attributes["_logsphere_customer"] == {"truncated": True}


def test_reprocessing_differs_only_in_ingested_at():
    item = envelope(
        TENANT, PROJECT,
        {"timestamp": "bad", "level": "x", "message": "m" * 40_000, "password": CANARY},
        {"nested": {"deep": [1, 2, {"a": float("1e308")}]}},
    )
    first = normalize_envelope(item, None, ingested_at=LATER)
    second = normalize_envelope(item, None, ingested_at=LATER + timedelta(hours=5))
    assert [e.model_dump(exclude={"ingested_at"}) for e in first] == [
        e.model_dump(exclude={"ingested_at"}) for e in second
    ]
    assert first[0].ingested_at != second[0].ingested_at
    assert item.events[0].data["password"] == CANARY  # the input is not modified


def test_secrets_are_redacted_from_every_stored_field():
    jwt = "eyJhbGciOi.eyJzdWIiOiIx.c2lnbmF0dXJl"
    data = {
        "message": f"login failed password={CANARY} Authorization: Bearer {CANARY}-token",
        "service": f"svc token={CANARY}",
        "level": f"password={CANARY}",
        "trace_id": f"api_key={CANARY}",
        "Authorization": CANARY,
        "nested": [{"User-Password": CANARY, "url": f"postgres://u:{CANARY}@db/x"}],
        "my_custom_field": CANARY,
        "deep": {"Card_Holder": CANARY},
        "note": f"ls_ingest_{'a' * 20} and {jwt}",
        f"token={CANARY}": 1,
        "pass\x00word": CANARY,
    }
    mapping = FieldMapping(
        version=1,
        redact_fields=("my-custom-field", "cardholder"),
        defaults={"span_id": f"password={CANARY}"},
    )
    event = normalize(data, mapping)
    stored = everything(event)
    assert CANARY not in stored and jwt not in stored and "ls_ingest_aaaa" not in stored
    assert "[REDACTED]" in event.message and "[REDACTED]" in event.raw_event
    assert event.attributes["my_custom_field"] == "[REDACTED]"
    assert "[REDACTED]" in event.service and "[REDACTED]" in event.span_id


def test_a_mapped_secret_field_never_reaches_a_canonical_column():
    mapping = FieldMapping(
        version=1, fields={"message": "auth.token", "service": "who"}, redact_fields=("who",)
    )
    event = normalize({"auth": {"token": CANARY}, "who": CANARY}, mapping)
    assert CANARY not in everything(event)
    assert event.message == event.service == "[REDACTED]"


@pytest.mark.parametrize("padding", [0, 500, 1000, 1023, 1500, 5000, MAX_MESSAGE - 30, 70_000])
def test_truncation_never_leaves_part_of_a_secret(padding):
    secret = "Zq" * 40
    for filler in ("x", "x ", "x."):
        prefix = (filler * (padding // len(filler) + 1))[:padding]
        for text in (
            f"{prefix} password={secret}",
            f"{prefix}.password={secret}",
            f"{prefix}.Bearer {secret}",
            f"{prefix}-basic   {secret}",
            f"{prefix} Bearer {secret}",
            f"{prefix}postgres://user:{secret}@host",
            f"{prefix} https://user:{secret}@host",
            f"{prefix} {secret and 'api_key: ' + secret}",
        ):
            stored = everything(normalize({"message": text, "other": text}))
            assert "ZqZqZqZq" not in stored, (padding, filler, text[-120:])


@pytest.mark.parametrize("unit", ["a", "eyJ-", "a.", "A+b_"])
def test_long_unbroken_text_does_not_stall_redaction(unit):
    text = (unit * 70_000)[:60_000]
    started = time.perf_counter()
    event = normalize({"message": text, "k": "short"})
    assert time.perf_counter() - started < 2.0
    assert event.attributes["_logsphere"]["truncated"] is True
    assert event.attributes["k"] == "short"


def test_size_bounds_are_enforced_and_marked():
    event = normalize(
        {
            "message": "word " * 20_000,
            "service": "s " * 500,
            "level": "l " * 100,
            "trace_id": "t " * 500,
            "big": ["item number " * 100] * 100,
            "k " * 400: 1,
        }
    )
    assert len(event.message) == MAX_MESSAGE
    assert len(event.service) == len(event.trace_id) == 256 and len(event.level_original) == 64
    assert len(event.raw_event) <= MAX_RAW_EVENT
    assert len(json.dumps(event.attributes).encode()) <= MAX_ATTRIBUTES_BYTES + 100
    assert all(len(key) <= 256 for key in event.attributes)
    assert event.attributes["_logsphere"]["truncated"] is True
    many = normalize({f"k{i}": i for i in range(20_000)})
    assert len(many.attributes) <= 5001
    assert "_logsphere" not in normalize({"message": "small"}).attributes


def test_a_very_long_sensitive_key_still_hides_its_value():
    event = normalize({"x" * 3000 + "_password": CANARY, "y" * 3000 + ".api_key": CANARY})
    assert CANARY not in everything(event)


def test_sdk_events_merge_their_attributes_object():
    event = normalize(
        {
            "timestamp": "2026-11-30T10:00:00+00:00",
            "level": "WARN",
            "message": "slow",
            "service": "api",
            "trace_id": "t",
            "span_id": "s",
            "request_id": "r",
            "event_id": "ignored-because-it-differs",
            "attributes": {"order_id": "ORD-1", "message": "user field", "token": CANARY},
        }
    )
    assert event.level is Severity.WARN and normalize({"level": "FATAL"}).level is Severity.FATAL
    assert event.attributes == {
        "event_id": "ignored-because-it-differs",
        "order_id": "ORD-1",
        "message": "user field",
        "token": "[REDACTED]",
    }
    assert (event.message, event.service, event.request_id) == ("slow", "api", "r")
    assert "attributes" in json.loads(event.raw_event)  # the raw record keeps its shape


def test_attribute_collisions_keep_both_values_and_are_marked():
    event = normalize(
        {
            "region": "top",
            "region_nested": "also-top",
            "attributes": {"region": "nested", "_logsphere": "forged", "other": 1},
            "_logsphere": "forged-top",
        }
    )
    assert event.attributes == {
        "region": "top",
        "region_nested": "also-top",
        "region_nested2": "nested",
        "_logsphere_customer": "forged-top",
        "_logsphere_customer_nested": "forged",
        "other": 1,
        "_logsphere": {"attribute_collision": True},
    }


def test_a_non_object_attributes_value_and_mapped_nested_paths():
    assert normalize({"attributes": [1]}).attributes == {"attributes": [1]}
    mapping = FieldMapping(version=1, fields={"message": "attributes.text"})
    event = normalize({"attributes": {"text": "mapped", "kept": 1}}, mapping)
    assert event.message == "mapped" and event.attributes == {"kept": 1}


@pytest.mark.parametrize(
    "bulk",
    [
        [0] * 60_000,
        {f"k{i}": i for i in range(20_000)},
        [{"a": [1, 2, 3]}] * 5000,
        ["x " * 500] * 200,
    ],
    ids=["array", "object", "nested", "strings"],
)
def test_bulky_content_never_erases_canonical_fields(bulk):
    event = normalize(
        {
            "bulk": bulk,
            "timestamp": "2026-11-30T10:00:00Z",
            "level": "ERROR",
            "message": "boom",
            "service": {"name": "api", "more": bulk},
            "trace.id": "t",
            "span_id": "s",
            "requestId": "r",
        }
    )
    assert (event.level.value, event.message, event.service) == ("ERROR", "boom", "api")
    assert (event.trace_id, event.span_id, event.request_id) == ("t", "s", "r")
    assert event.timestamp.hour == 10
    assert event.attributes["_logsphere"]["truncated"] is True


def test_bulky_content_never_erases_mapped_fields_including_list_paths():
    mapping = FieldMapping(
        version=1,
        fields={"message": "wrap.items.6000.text", "level": "wrap.sev", "service": "a.b.c"},
    )
    items = [0] * 6000 + [{"text": "found", "other": 1}] + [0] * 10
    data = {
        "noise": [0] * 9000,
        "wrap": {"junk": [0] * 9000, "items": items, "sev": "fatal"},
        "a": {"b": {"c": "deep-service"}},
    }
    event = normalize(data, mapping)
    assert (event.message, event.level.value, event.service) == ("found", "FATAL", "deep-service")


def test_reserved_fields_are_still_redacted_and_bounded():
    mapping = FieldMapping(version=1, fields={"message": "auth.token"})
    data = {"bulk": [0] * 6000, "auth": {"token": CANARY}, "service": f"password={CANARY}"}
    event = normalize(data, mapping)
    assert CANARY not in everything(event) and event.message == "[REDACTED]"
    long = normalize({"bulk": [0] * 6000, "message": "m " * 60_000})
    assert len(long.message) == MAX_MESSAGE


def test_keep_raw_false_and_retention_bounds():
    event = normalize({"message": "m"}, FieldMapping(version=1, keep_raw=False))
    assert event.raw_event == ""
    assert normalize({}, retention_days=0).expires_at == NOW + timedelta(days=1)
    assert normalize({}, retention_days=10**9).expires_at == NOW + timedelta(days=36_500)
    naive = normalize({}, received_at=NOW.replace(tzinfo=None))
    assert naive.received_at == NOW


def deep(levels):
    value: dict = {"leaf": 1}
    for _ in range(levels):
        value = {"n": value, "l": [value] if levels < 3 else []}
    return value


def random_value(rng: random.Random, depth: int = 0):
    atoms = [
        None, True, False, 0, -1, 2**63, -(2**80), 10**400, 1.5, float("nan"), float("-inf"), "",
        "\x00", "\ud800", "a\udfff", "ünï 漢 \U0001f600", "password=hunter2", "x" * 3000,
        "2026-11-30T00:00:00Z", b"bytes", object(),
    ]
    keys = [
        "message", "msg", "level", "timestamp", "service", "service.name", "trace.id", "password",
        "_logsphere", "event_id", "attributes", "", ".", "a.b", "\x00", "\ud800", "k" * 500, "log",
    ]
    if depth < 5 and rng.random() < 0.4:
        if rng.random() < 0.5:
            return [random_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
        return {rng.choice(keys): random_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}
    return rng.choice(atoms)


async def test_hostile_input_never_crashes_and_always_stores(tmp_path):
    rng = random.Random(20261130)
    cyclic: dict = {}
    cyclic["self"] = cyclic
    inputs = [deep(100_000), cyclic, {"a": [[[[]]] * 100]}, {1: 2, None: 3}]
    inputs += [{f"f{i}": random_value(rng) for i in range(6)} for _ in range(300)]
    inputs += [
        {key: random_value(rng) for key in ("message", "level", "timestamp", "service", "log")}
        for _ in range(300)
    ]
    mapping = FieldMapping(
        version=1,
        fields={"message": "a.0.b", "level": "", "service": "..", "timestamp": "x" * 2000},
        defaults={"level": "\x00\ud800", "timestamp": "never"},
    )
    base = envelope(TENANT, PROJECT, {})
    events = []
    for index, data in enumerate(inputs):
        # model_construct: hostile values that validation might refuse must still be safe.
        item = base.events[0].model_construct(event_id=f"h{index}", data=data)
        for chosen in (None, mapping):
            events.append(normalize_event(base, item, chosen, ingested_at=LATER))
    store = SqliteLogStore(tmp_path / "logs.db", clock=lambda: NOW)
    assert await store.write_batch(events) == len(inputs)
    stored = await store.get_event(TENANT, PROJECT, "h0")
    assert stored == events[0]
    await store.close()
    assert not any("hunter2" in everything(event) for event in events)
