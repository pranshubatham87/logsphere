"""OTLP/HTTP logs on the ingestion app: POST /v1/ingest/otlp/v1/logs."""

import asyncio
import gzip
import json
import random
import threading
import uuid
import zlib
from datetime import UTC, datetime

import pytest
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
    ExportLogsServiceRequest,
    ExportLogsServiceResponse,
)
from opentelemetry.proto.common.v1.common_pb2 import AnyValue, ArrayValue, KeyValue, KeyValueList
from opentelemetry.proto.logs.v1.logs_pb2 import LogRecord, ResourceLogs, ScopeLogs

from logsphere.broker import create_broker
from logsphere.contracts.errors import Forbidden
from logsphere.contracts.models import EventEnvelope
from logsphere.ingestion import otlp
from logsphere.ingestion.main import IngestionLimits
from logsphere.ingestion.validation import check_events
from tests.ingestion.test_ingestion_api import (
    CANARY,
    TOKEN,
    URL,
    Api,
    batch,
    envelope,
    principal,
    sample,
    settings,
)

OTLP_URL = "/v1/ingest/otlp/v1/logs"
PB = "application/x-protobuf"
JS = "application/json"
TRACE = "0af7651916cd43dd8448eb211c80319c"
SPAN = "b7ad6b7169203331"
# 2026-03-01T12:00:00.123456789Z
NANOS = int(datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC).timestamp()) * 10**9 + 123_456_789


def kv(key, value):
    return KeyValue(key=key, value=any_value(value))


def any_value(value):
    if isinstance(value, bool):
        return AnyValue(bool_value=value)
    if isinstance(value, int):
        return AnyValue(int_value=value)
    if isinstance(value, float):
        return AnyValue(double_value=value)
    if isinstance(value, bytes):
        return AnyValue(bytes_value=value)
    if isinstance(value, list):
        return AnyValue(array_value=ArrayValue(values=[any_value(v) for v in value]))
    if isinstance(value, dict):
        return AnyValue(kvlist_value=KeyValueList(values=[kv(k, v) for k, v in value.items()]))
    return AnyValue(string_value=value)


def record(**fields):
    attributes = fields.pop("attributes", {})
    body = fields.pop("body", "hello")
    values = {
        "time_unix_nano": NANOS,
        "severity_number": 9,
        "trace_id": bytes.fromhex(TRACE),
        "span_id": bytes.fromhex(SPAN),
        **fields,
    }
    if body is not None:
        values["body"] = any_value(body)
    return LogRecord(**values, attributes=[kv(k, v) for k, v in attributes.items()])


def export(records, *, resource=None, scope=None, more=()):
    resource = {"service.name": "checkout"} if resource is None else resource
    from opentelemetry.proto.common.v1.common_pb2 import InstrumentationScope
    from opentelemetry.proto.resource.v1.resource_pb2 import Resource

    return ExportLogsServiceRequest(
        resource_logs=[
            ResourceLogs(
                resource=Resource(attributes=[kv(k, v) for k, v in resource.items()]),
                scope_logs=[
                    ScopeLogs(
                        scope=InstrumentationScope(**(scope or {})),
                        log_records=list(records),
                    )
                ],
            ),
            *more,
        ]
    )


class Otlp(Api):
    async def send(
        self,
        message=None,
        *,
        content=None,
        kind=PB,
        headers=None,
        token=TOKEN,
        ip="10.0.0.1",
        auth=True,
    ):
        if content is None:
            content = message.SerializeToString()
        merged = {"Content-Type": kind, **(headers or {})}
        if auth and token is not None:
            merged["Authorization"] = f"Bearer {token}"
        async with self.client(ip) as client:
            return await client.post(OTLP_URL, content=content, headers=merged)

    def events(self):
        result = []
        for _, value in self.broker.messages:
            result.extend(EventEnvelope.model_validate_json(value).events)
        return result


def jbody(**extra):
    return {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}}]
                },
                "scopeLogs": [
                    {
                        "scope": {"name": "lib", "version": "1.2"},
                        "logRecords": [
                            {
                                "timeUnixNano": str(NANOS),
                                "severityNumber": 9,
                                "body": {"stringValue": "hello"},
                                "traceId": TRACE,
                                "spanId": SPAN,
                                **extra,
                            }
                        ],
                    }
                ],
            }
        ]
    }


def as_json(body) -> bytes:
    return json.dumps(body).encode()


# ---- Success and mapping --------------------------------------------------------


async def test_protobuf_is_accepted_published_and_answered_per_the_spec():
    who = principal(mapping_version=3, retention_days=30)
    api = Otlp(who)
    message = export(
        [
            record(
                body="user logged in",
                severity_text="Information",
                attributes={"user.id": 42, "ok": True, "ratio": 1.5, "tags": ["a", "b"]},
            )
        ],
        resource={"service.name": "checkout", "host.name": "h1"},
        scope={"name": "lib", "version": "1.2"},
    )
    before = sample("logsphere_ingestion_events_total", outcome="accepted")
    response = await api.send(message)
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == PB
    parsed = ExportLogsServiceResponse()
    parsed.ParseFromString(response.content)
    assert not parsed.HasField("partial_success")
    key, value = api.broker.messages[0]
    assert key == f"{who.tenant_id}:{who.project_id}"
    sent = EventEnvelope.model_validate_json(value)
    assert (sent.tenant_id, sent.project_id) == (who.tenant_id, who.project_id)
    assert (sent.mapping_version, sent.retention_days, sent.environment) == (3, 30, "production")
    assert sent.request_id == response.headers["x-request-id"]
    assert sent.events[0].data == {
        "timestamp": "2026-03-01T12:00:00.123456+00:00",
        "timestamp_ns": str(NANOS),
        "level": "INFO",
        "message": "user logged in",
        "service": "checkout",
        "trace_id": TRACE,
        "span_id": SPAN,
        "attributes": {"user.id": 42, "ok": True, "ratio": 1.5, "tags": ["a", "b"]},
        "resource": {"host.name": "h1"},
        "scope": {"name": "lib", "version": "1.2"},
        "severity_number": 9,
        "severity_text": "Information",
    }
    assert sample("logsphere_ingestion_events_total", outcome="accepted") == before + 1


async def test_json_mapping_ids_int64_strings_and_any_values():
    api = Otlp()
    body = jbody(
        body={
            "kvlistValue": {
                "values": [
                    {"key": "n", "value": {"intValue": "9223372036854775807"}},
                    {"key": "neg", "value": {"intValue": -5}},
                    {"key": "d", "value": {"doubleValue": 2.5}},
                    {"key": "inf", "value": {"doubleValue": "Infinity"}},
                    {"key": "b", "value": {"bytesValue": "AAEC"}},
                    {"key": "arr", "value": {"arrayValue": {"values": [{"boolValue": True}, {}]}}},
                ]
            }
        },
        attributes=[{"key": "k", "value": {"stringValue": "v"}}],
        severityNumber="SEVERITY_NUMBER_ERROR2",
    )
    response = await api.send(content=as_json(body), kind=JS + "; charset=utf-8")
    assert response.status_code == 200, response.text
    assert response.json() == {}
    assert response.headers["content-type"].startswith(JS)
    data = api.events()[0].data
    assert data["level"] == "ERROR" and data["severity_number"] == 18
    assert data["trace_id"] == TRACE and data["span_id"] == SPAN
    structured = {
        "n": 2**63 - 1,
        "neg": -5,
        "d": 2.5,
        "inf": "Infinity",
        "b": "AAEC",
        "arr": [True, None],
    }
    assert data["body"] == structured
    assert json.loads(data["message"]) == structured
    assert data["attributes"] == {"k": "v"}
    assert data["scope"] == {"name": "lib", "version": "1.2"}


async def test_json_accepts_proto_field_names_and_upper_case_ids():
    api = Otlp()
    body = {
        "resource_logs": [
            {
                "scope_logs": [
                    {
                        "log_records": [
                            {"trace_id": TRACE.upper(), "body": {"string_value": "x"}}
                        ]
                    }
                ]
            }
        ]
    }
    assert (await api.send(content=as_json(body), kind=JS)).status_code == 200
    assert api.events()[0].data == {"message": "x", "trace_id": TRACE}


async def test_observed_time_is_the_fallback_and_no_time_means_no_timestamp():
    api = Otlp()
    message = export(
        [
            record(time_unix_nano=0, observed_time_unix_nano=NANOS),
            record(time_unix_nano=0, body="no time"),
            record(observed_time_unix_nano=NANOS + 5 * 10**9),
        ]
    )
    assert (await api.send(message)).status_code == 200
    first, second, third = (e.data for e in api.events())
    assert first["timestamp"] == "2026-03-01T12:00:00.123456+00:00"
    assert "observed_timestamp" not in first
    assert "timestamp" not in second
    assert third["timestamp"] == first["timestamp"]
    assert third["observed_timestamp"] == "2026-03-01T12:00:05.123456+00:00"


@pytest.mark.parametrize(
    ("number", "text", "level"),
    [(1, "", "TRACE"), (4, "", "TRACE"), (5, "", "DEBUG"), (9, "", "INFO"), (12, "x", "INFO"),
     (13, "", "WARN"), (17, "", "ERROR"), (21, "", "FATAL"), (24, "", "FATAL"),
     (0, "notice", "notice"), (0, "", None), (99, "weird", "weird")],
)
async def test_severity_maps_to_level(number, text, level):
    api = Otlp()
    message = export([record(severity_number=number, severity_text=text)])
    assert (await api.send(message)).status_code == 200
    assert api.events()[0].data.get("level") == level


async def test_body_kinds_and_a_missing_body():
    api = Otlp()
    message = export(
        [
            record(body=5),
            record(body=False),
            record(body=b"\x00\x01"),
            record(body=["a", 1]),
            record(body=None),
        ]
    )
    assert (await api.send(message)).status_code == 200
    data = [e.data for e in api.events()]
    assert data[0]["message"] == 5 and data[1]["message"] is False
    assert data[2]["message"] == "AAE="
    assert data[3]["message"] == '["a",1]' and data[3]["body"] == ["a", 1]
    assert "message" not in data[4] and "body" not in data[4]


async def test_sanitized_not_rejected_nul_control_characters_and_odd_keys():
    api = Otlp()
    message = export(
        [
            record(
                body="a\x00b",
                attributes={"": 1, "k\x01y": 2, "x" * 300: 3, "dup": 1, "n\x00": 1},
            )
        ]
    )
    assert (await api.send(message)).status_code == 200
    data = api.events()[0].data
    assert data["message"] == "a�b"
    attrs = data["attributes"]
    assert attrs["_empty"] == 1 and attrs["k_y"] == 2 and attrs["n_"] == 1
    long_key = next(k for k in attrs if k.startswith("xxx"))
    assert len(long_key) == 256 and long_key.endswith("[TRUNCATED]")
    check_events(
        [e.data for e in api.events()], max_bytes=65_536, max_depth=16, max_key_length=256,
        max_fields=1_000,
    )


async def test_colliding_attribute_names_are_all_kept():
    api = Otlp()
    message = export([record(attributes={"a\x01": 1, "a\x02": 2, "a_": 3})])
    assert (await api.send(message)).status_code == 200
    attrs = api.events()[0].data["attributes"]
    assert sorted(attrs.values()) == [1, 2, 3] and len(attrs) == 3


# ---- Equivalence with the native path -------------------------------------------


NATIVE_EVENT = {
    "timestamp": "2026-03-01T12:00:00.123456+00:00",
    "timestamp_ns": str(NANOS),
    "level": "ERROR",
    "message": "payment failed",
    "service": "checkout",
    "trace_id": TRACE,
    "span_id": SPAN,
    "attributes": {"order": 7, "retry": False, "tags": ["x"]},
    "resource": {"host.name": "h1"},
    "scope": {"name": "lib"},
    "severity_number": 17,
}


def equivalent_message():
    return export(
        [
            record(
                body="payment failed",
                severity_number=17,
                attributes={"order": 7, "retry": False, "tags": ["x"]},
            )
        ],
        resource={"service.name": "checkout", "host.name": "h1"},
        scope={"name": "lib"},
    )


def comparable(sent: EventEnvelope):
    """Everything in the envelope except what is random or derived from the request."""
    dump = sent.model_dump(mode="json")
    for name in ("batch_id", "request_id", "received_at"):
        dump.pop(name)
    for event in dump["events"]:
        event.pop("event_id")
    return dump


@pytest.mark.parametrize("wire", ["protobuf", "json", "gzip"])
async def test_otlp_and_native_publish_equivalent_envelopes(wire):
    who = principal(mapping_version=2, retention_days=14)
    native, other = Api(who), Otlp(who)
    assert (await native.post(batch(NATIVE_EVENT, environment="production"))).status_code == 202
    message = equivalent_message()
    if wire == "protobuf":
        response = await other.send(message)
    elif wire == "gzip":
        response = await other.send(content=gzip.compress(message.SerializeToString()),
                                    headers={"Content-Encoding": "gzip"})
    else:
        from google.protobuf.json_format import MessageToDict

        body = MessageToDict(message)
        rec = body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
        # protobuf JSON uses base64 ids; OTLP/JSON uses hex
        rec["traceId"], rec["spanId"] = TRACE, SPAN
        response = await other.send(content=as_json(body), kind=JS)
    assert response.status_code == 200, response.text
    assert comparable(envelope(native)) == comparable(envelope(other))
    assert envelope(native).events[0].event_id != envelope(other).events[0].event_id


async def test_equivalent_data_normalizes_to_the_same_stored_event():
    from logsphere.processing.normalize import normalize_event

    who = principal()
    native, other = Api(who), Otlp(who)
    await native.post(batch(NATIVE_EVENT))
    await other.send(equivalent_message())
    at = datetime(2026, 3, 1, 12, 5, tzinfo=UTC)
    stored = []
    for api in (native, other):
        sent = envelope(api)
        stored.append(
            normalize_event(sent, sent.events[0], None, ingested_at=at).model_dump(mode="json")
        )
    for item in stored:
        for name in ("event_id", "batch_id", "received_at", "expires_at", "raw_event"):
            item.pop(name, None)
    assert stored[0] == stored[1]
    assert stored[0]["service"] == "checkout" and stored[0]["level"] == "ERROR"
    assert stored[0]["trace_id"] == TRACE


# ---- Deterministic ids ------------------------------------------------------------


async def test_retried_request_gets_the_same_event_and_batch_ids():
    first, other = Otlp(), Otlp()
    message = export([record(body="a"), record(body="a"), record(body="b")])
    for api in (first, first, other):
        assert (await api.send(message)).status_code == 200
    a = EventEnvelope.model_validate_json(first.broker.messages[0][1])
    b = EventEnvelope.model_validate_json(first.broker.messages[1][1])
    c = EventEnvelope.model_validate_json(other.broker.messages[0][1])
    ids = [e.event_id for e in a.events]
    assert ids == [e.event_id for e in b.events] and a.batch_id == b.batch_id
    assert len(set(ids)) == 3  # identical records in one request are not merged
    assert ids != [e.event_id for e in c.events]  # scoped by project
    other_content = export([record(body="a"), record(body="a"), record(body="c")])
    await first.send(other_content)
    d = EventEnvelope.model_validate_json(first.broker.messages[2][1])
    assert d.events[0].event_id == ids[0] and d.events[2].event_id != ids[2]
    assert d.batch_id != a.batch_id


async def test_large_request_is_split_and_a_partial_publish_is_safe_to_retry():
    api = Otlp(limits=IngestionLimits())
    message = export([record(body=f"m{i}") for i in range(1_200)])
    assert (await api.send(message)).status_code == 200
    sizes = [len(EventEnvelope.model_validate_json(v).events) for _, v in api.broker.messages]
    assert sizes == [500, 500, 200]
    first_run = list(api.broker.messages)

    flaky = Otlp()
    real = flaky.broker.publish
    calls = 0

    async def publish(key, value):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("down")
        return await real(key, value)

    flaky.broker.publish = publish
    response = await flaky.send(message)
    assert response.status_code == 503  # never 200 when part of it is not durable
    assert len(flaky.broker.messages) == 1
    assert (await flaky.send(message)).status_code == 200
    retried = [EventEnvelope.model_validate_json(v) for _, v in flaky.broker.messages]
    # the first message was published twice with identical content (storage dedups)
    assert retried[0].events == retried[1].events
    assert [e.event_id for e in retried[1].events] != [e.event_id for e in retried[2].events]


async def test_batches_are_also_split_by_bytes():
    api = Otlp(config=settings(max_request_bytes=1_048_576))
    rng = random.Random(1)
    words = [f"w{n:03d}x" for n in range(256)]
    # ~3.6 MB decoded, but compressible only a few times over: well inside the ratio limit
    message = export(
        [record(body=" ".join(rng.choice(words) for _ in range(5_000))) for _ in range(120)]
    )
    body = gzip.compress(message.SerializeToString())
    assert len(body) < 1_048_576
    response = await api.send(content=body, headers={"Content-Encoding": "gzip"})
    assert response.status_code == 200, response.text
    assert len(api.broker.messages) >= 4
    assert all(len(v) <= 1_048_576 + 500 * 256 + 65_536 for _, v in api.broker.messages)
    assert sum(len(EventEnvelope.model_validate_json(v).events) for _, v in api.broker.messages) == 120


# ---- Environment -------------------------------------------------------------------


async def test_environment_header_resource_attribute_default_and_grouping():
    api = Otlp()
    assert (await api.send(export([record()]))).status_code == 200
    assert (await api.send(export([record()], resource={"deployment.environment": "staging"}))
            ).status_code == 200
    assert (await api.send(export([record()], resource={"deployment.environment.name": "qa",
                                                       "deployment.environment": "old"}))
            ).status_code == 200
    header = await api.send(export([record()], resource={"deployment.environment": "staging"}),
                            headers={"X-LogSphere-Environment": "canary"})
    assert header.status_code == 200
    envs = [EventEnvelope.model_validate_json(v).environment for _, v in api.broker.messages]
    assert envs == ["production", "staging", "qa", "canary"]

    mixed = Otlp()
    more = export([record(body="b")], resource={"deployment.environment": "staging"}).resource_logs
    message = export([record(body="a")], more=more)
    assert (await mixed.send(message)).status_code == 200
    got = {EventEnvelope.model_validate_json(v).environment for _, v in mixed.broker.messages}
    assert got == {"production", "staging"}


async def test_bad_environment_value_rejects_the_header_and_the_records_not_the_request():
    api = Otlp()
    bad_header = await api.send(export([record()]), headers={"X-LogSphere-Environment": "no way"})
    assert bad_header.status_code == 400 and not api.broker.messages
    message = export([record()], resource={"deployment.environment": "has space"})
    response = await api.send(message)
    assert response.status_code == 200 and not api.broker.messages
    parsed = ExportLogsServiceResponse.FromString(response.content)
    assert parsed.partial_success.rejected_log_records == 1
    assert "invalid_environment" in parsed.partial_success.error_message


async def test_key_restricted_to_environments_is_enforced():
    api = Otlp(principal(environments=frozenset({"production"})))
    ok = await api.send(export([record()]))
    refused = await api.send(export([record()], resource={"deployment.environment": "prod2"}))
    assert (ok.status_code, refused.status_code) == (200, 403)
    assert len(api.broker.messages) == 1


# ---- Partial success ---------------------------------------------------------------


def deep_any(depth):
    value = AnyValue(string_value="leaf")
    for _ in range(depth):
        value = AnyValue(array_value=ArrayValue(values=[value]))
    return value


async def test_invalid_records_are_rejected_individually_with_a_partial_success():
    api = Otlp(config=settings(max_event_bytes=4096))
    many = {f"k{i}": 1 for i in range(1_001)}
    message = export(
        [
            record(body="ok 1"),
            record(body="z" * 5_000),  # event too large
            record(body="ok 2"),
            record(body="deep", attributes={}, **{}),
            record(body="fields", attributes=many),
        ]
    )
    message.resource_logs[0].scope_logs[0].log_records[3].body.CopyFrom(deep_any(30))
    before = sample("logsphere_ingestion_events_total", outcome="rejected")
    response = await api.send(message)
    assert response.status_code == 200
    partial = ExportLogsServiceResponse.FromString(response.content).partial_success
    assert partial.rejected_log_records == 3
    for reason in ("event_too_large", "too_deeply_nested", "too_many_fields"):
        assert reason in partial.error_message
    assert "zzzz" not in partial.error_message
    assert [e.data["message"] for e in api.events()] == ["ok 1", "ok 2"]
    assert sample("logsphere_ingestion_events_total", outcome="rejected") == before + 3


async def test_json_partial_success_shape_has_int64_as_a_string():
    api = Otlp(config=settings(max_event_bytes=256))
    body = jbody(body={"stringValue": "q" * 1_000})
    response = await api.send(content=as_json(body), kind=JS)
    assert response.status_code == 200
    partial = response.json()["partialSuccess"]
    assert partial["rejectedLogRecords"] == "1" and "event_too_large" in partial["errorMessage"]
    assert not api.broker.messages


async def test_everything_accepted_passes_the_native_validator():
    """The worker must never dead-letter what ingestion accepted."""
    api = Otlp(config=settings(max_event_bytes=2_048))
    records = [
        record(body="x" * n, attributes={f"a{j}": "v" * 20 for j in range(n % 40)})
        for n in range(0, 3_000, 37)
    ]
    response = await api.send(export(records))
    assert response.status_code == 200
    events = [e.data for e in api.events()]
    assert 0 < len(events) < len(records)
    check_events(events, max_bytes=2_048, max_depth=16, max_key_length=256, max_fields=1_000)
    rejected = ExportLogsServiceResponse.FromString(response.content).partial_success
    assert rejected.rejected_log_records + len(events) == len(records)


async def test_an_empty_request_is_a_successful_noop():
    api = Otlp()
    for kind, content in ((PB, b""), (JS, b"{}"), (PB, ExportLogsServiceRequest().SerializeToString())):
        assert (await api.send(content=content, kind=kind)).status_code == 200
    assert not api.broker.messages


# ---- Authentication ----------------------------------------------------------------


async def test_key_may_arrive_as_bearer_encoded_bearer_or_dedicated_header():
    api = Otlp()
    message = export([record()])
    bare = {"Content-Type": PB}
    async with api.client() as client:
        results = [
            await client.post(OTLP_URL, content=message.SerializeToString(),
                              headers={**bare, "Authorization": f"Bearer {TOKEN}"}),
            await client.post(OTLP_URL, content=message.SerializeToString(),
                              headers={**bare, "Authorization": f"bearer%20{TOKEN}"}),
            await client.post(OTLP_URL, content=message.SerializeToString(),
                              headers={**bare, "X-LogSphere-Key": TOKEN}),
        ]
        refused = [
            await client.post(OTLP_URL, content=b"", headers=bare),
            await client.post(OTLP_URL, content=b"", headers={**bare, "Authorization": TOKEN}),
            await client.post(OTLP_URL, content=b"", headers={**bare, "X-LogSphere-Key": "junk"}),
            # the dedicated header never overrides a bad Authorization header
            await client.post(OTLP_URL, content=b"",
                              headers={**bare, "Authorization": "Basic x", "X-LogSphere-Key": TOKEN}),
        ]
    assert [r.status_code for r in results] == [200, 200, 200]
    assert [r.status_code for r in refused] == [401] * 4


async def test_the_native_endpoint_does_not_accept_the_alternative_header():
    api = Otlp()
    async with api.client() as client:
        response = await client.post(URL, content=json.dumps(batch()).encode(),
                                     headers={"Content-Type": JS, "X-LogSphere-Key": TOKEN})
    assert response.status_code == 401


async def test_scope_and_credential_failures_share_the_address_throttle_with_native():
    api = Otlp(readonly=principal(scopes=frozenset()), inactive=Forbidden("not active"))
    assert (await api.send(export([record()]), token="readonly")).status_code == 403
    assert (await api.send(export([record()]), token="inactive")).status_code == 403
    statuses = []
    for _ in range(30):
        statuses.append((await api.send(export([record()]), token="junk", ip="10.9.9.9")).status_code)
    assert statuses[0] == 401 and statuses[-1] == 429
    # The same address is now suspect for the native endpoint as well.
    native = await api.post(token="junk", ip="10.9.9.9")
    assert native.status_code == 429
    # A known good key from another address is unaffected, on both endpoints.
    assert (await api.send(export([record()]), ip="10.9.9.10")).status_code == 200


class Spy:
    """An ASGI client that records whether the body was ever requested."""

    def __init__(self, app, headers):
        self.reads = 0
        self.status = None
        self.task = asyncio.ensure_future(self.run(app, headers))

    async def run(self, app, headers):
        scope = {
            "type": "http", "method": "POST", "path": OTLP_URL, "headers": headers,
            "client": ("10.0.0.1", 1), "query_string": b"", "http_version": "1.1",
            "scheme": "http", "server": ("t", 80),
        }

        async def receive():
            self.reads += 1
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                self.status = message["status"]

        await app(scope, receive, send)


async def test_the_body_of_a_refused_otlp_credential_is_never_read():
    api = Otlp()
    spy = Spy(api.app, [(b"content-type", PB.encode()), (b"authorization", b"Bearer junk"),
                        (b"content-length", b"100")])
    await asyncio.wait_for(spy.task, 5)
    assert (spy.status, spy.reads) == (401, 0)


# ---- Quotas, backpressure, failures --------------------------------------------------


async def test_request_quota_returns_429_with_retry_after():
    from tests.ingestion.test_ingestion_api import quota

    api = Otlp(principal(quota=quota(requests_per_second=0.1, burst_seconds=10)))
    statuses = [(await api.send(export([record()]))) for _ in range(3)]
    assert statuses[0].status_code == 200
    refused = [r for r in statuses if r.status_code == 429]
    assert refused and int(refused[0].headers["retry-after"]) >= 1
    assert refused[0].json()["error"]["details"] == {"limit": "key_requests"}


async def test_event_quota_and_burst_use_accepted_record_counts():
    from tests.ingestion.test_ingestion_api import quota

    api = Otlp(principal(quota=quota(events_per_second=2, burst_seconds=5)))  # 10 events
    assert (await api.send(export([record() for _ in range(10)]))).status_code == 200
    assert (await api.send(export([record()]))).status_code == 429
    bigger = Otlp(principal(quota=quota(events_per_second=2, burst_seconds=5)))
    assert (await bigger.send(export([record() for _ in range(11)]))).status_code == 413


async def test_decompressed_bytes_are_charged_against_the_byte_quota():
    from tests.ingestion.test_ingestion_api import quota

    api = Otlp(principal(quota=quota(bytes_per_second=1_000, burst_seconds=300)))  # 300 KB
    message = export([record(body="a" * 1_000) for _ in range(400)])  # ~420 KB, tiny compressed
    compressed = gzip.compress(message.SerializeToString())
    assert len(compressed) < 10_000
    response = await api.send(content=compressed, headers={"Content-Encoding": "gzip"})
    assert response.status_code == 413  # larger than the whole burst once decompressed
    assert not api.broker.messages


async def test_tenant_backlog_share_is_429_for_otlp_too(tmp_path):
    config = settings(broker_max_backlog_messages=10, broker_sqlite_path=str(tmp_path / "b.db"))
    broker = create_broker(config)
    try:
        api = Otlp(config=config, broker=broker, other=principal())
        responses = await asyncio.gather(*(api.send(export([record()])) for _ in range(12)))
        assert sorted(r.status_code for r in responses) == [200] * 5 + [429] * 7
        refused = next(r for r in responses if r.status_code == 429)
        assert int(refused.headers["retry-after"]) >= 1
        assert refused.json()["error"]["details"] == {"limit": "tenant_backlog"}
        assert (await api.send(export([record()]), token="other")).status_code == 200
    finally:
        await broker.close()


async def test_broker_failure_is_503_and_success_waits_for_the_publish():
    api = Otlp()
    api.broker.error = RuntimeError(CANARY)
    response = await api.send(export([record()]))
    assert response.status_code == 503 and CANARY not in response.text
    assert int(response.headers["retry-after"]) >= 1
    api.broker.error = None
    api.broker.gate = asyncio.Event()
    task = asyncio.ensure_future(api.send(export([record()])))
    while not api.broker.waiting:
        await asyncio.sleep(0.005)
    assert not task.done()
    api.broker.gate.set()
    assert (await asyncio.wait_for(task, 5)).status_code == 200


async def test_publish_timeout_is_503():
    api = Otlp(limits=IngestionLimits(publish_timeout_seconds=0.05))
    api.broker.gate = asyncio.Event()
    response = await api.send(export([record()]))
    assert response.status_code == 503


async def test_in_flight_slots_are_shared_with_native_and_released():
    api = Otlp(limits=IngestionLimits(max_in_flight_per_tenant=2))
    api.broker.gate = asyncio.Event()
    held = [asyncio.ensure_future(api.send(export([record()]))) for _ in range(2)]
    while api.broker.waiting < 2:
        await asyncio.sleep(0.005)
    refused = await api.send(export([record()]))
    assert refused.status_code == 429
    assert refused.json()["error"]["details"] == {"limit": "tenant_concurrent_requests"}
    api.broker.gate.set()
    assert [r.status_code for r in await asyncio.gather(*held)] == [200, 200]
    assert sample("logsphere_ingestion_in_flight_requests") == 0
    assert (await api.send(export([record()]))).status_code == 200


# ---- Compression ----------------------------------------------------------------------


async def test_gzip_is_accepted_for_both_encodings():
    api = Otlp()
    message = export([record(body="zip")])
    for content, kind in ((message.SerializeToString(), PB), (as_json(jbody()), JS)):
        response = await api.send(content=gzip.compress(content), kind=kind,
                                  headers={"Content-Encoding": "GZIP"})
        assert response.status_code == 200, response.text
    assert [e.data["message"] for e in api.events()] == ["zip", "hello"]


@pytest.mark.parametrize("encoding", ["br", "deflate", "zstd", "gzip, gzip", "compress", "x"])
async def test_other_content_encodings_are_refused(encoding):
    api = Otlp()
    response = await api.send(export([record()]), headers={"Content-Encoding": encoding})
    assert response.status_code == 415 and not api.broker.messages


async def test_identity_encoding_is_fine():
    api = Otlp()
    response = await api.send(export([record()]), headers={"Content-Encoding": "identity"})
    assert response.status_code == 200


async def test_decompression_bomb_is_refused_by_cap_and_ratio():
    config = settings()
    cap = config.max_request_bytes * IngestionLimits().max_decompressed_factor
    api = Otlp(config=config)
    # Far above the cap: 64 MiB of zeros is about 64 KiB compressed.
    bomb = gzip.compress(b"\x00" * (64 * 1024 * 1024), 9)
    assert len(bomb) < config.max_request_bytes
    response = await api.send(content=bomb, headers={"Content-Encoding": "gzip"})
    assert response.status_code == 413 and not api.broker.messages
    # Under the cap but far over the ratio: 2 MiB of zeros, ~2 KiB compressed.
    small = gzip.compress(b"\x00" * (2 * 1024 * 1024), 9)
    assert len(small) * 100 < 2 * 1024 * 1024 < cap
    response = await api.send(content=small, headers={"Content-Encoding": "gzip"})
    assert response.status_code == 413
    assert sample("logsphere_ingestion_rejected_requests_total", reason="too_large") >= 2


def test_gunzip_never_produces_more_than_the_allowance():
    data = gzip.compress(b"a" * 5_000_000)
    with pytest.raises(Exception) as caught:
        otlp.gunzip(data, max_output=1_000_000, max_ratio=100_000)
    assert caught.value.status == 413
    assert otlp.gunzip(gzip.compress(b"hello"), max_output=10, max_ratio=100) == b"hello"


@pytest.mark.parametrize(
    "make",
    [
        lambda raw: gzip.compress(raw)[:-6],  # truncated
        lambda raw: gzip.compress(raw) + b"junk",  # trailing data
        lambda raw: gzip.compress(raw) + gzip.compress(raw),  # second member
        lambda raw: zlib.compress(raw),  # zlib, not gzip
        lambda raw: raw,  # not compressed at all
        lambda raw: b"\x1f\x8b" + b"\xff" * 50,
        lambda raw: b"",
    ],
)
async def test_corrupt_gzip_is_400(make):
    api = Otlp()
    raw = export([record()]).SerializeToString()
    response = await api.send(content=make(raw), headers={"Content-Encoding": "gzip"})
    assert response.status_code == 400 and not api.broker.messages


# ---- Hostile and malformed input --------------------------------------------------------


def nested_protobuf(depth: int) -> bytes:
    """A kvlist nested depth levels, built without recursion in the test."""
    inner = b""
    for _ in range(depth):
        # field 6 (kvlist_value) holding one KeyValue(key="k", value=inner)
        kvlist = b"\x0a" + _length(b"\x0a\x01k" + b"\x12" + _length(inner))
        inner = b"\x32" + _length(kvlist)
    record_bytes = b"\x2a" + _length(inner)  # LogRecord.body = 5
    scope = b"\x12" + _length(record_bytes)  # ScopeLogs.log_records = 2
    resource = b"\x12" + _length(scope)  # ResourceLogs.scope_logs = 2
    return b"\x0a" + _length(resource)  # request.resource_logs = 1


def _length(payload: bytes) -> bytes:
    n, out = len(payload), bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out) + payload


@pytest.mark.parametrize("depth", [150, 5_000])
async def test_hostile_protobuf_nesting_is_400_without_a_crash(depth):
    api = Otlp()
    response = await api.send(content=nested_protobuf(depth))
    assert response.status_code == 400 and not api.broker.messages
    assert (await api.send(export([record()]))).status_code == 200  # the app is fine


async def test_protobuf_nesting_over_the_event_limit_but_parseable_is_a_record_rejection():
    api = Otlp()
    response = await api.send(content=nested_protobuf(20))
    assert response.status_code == 200
    partial = ExportLogsServiceResponse.FromString(response.content).partial_success
    assert partial.rejected_log_records == 1 and "too_deeply_nested" in partial.error_message


@pytest.mark.parametrize(
    "content",
    [
        b"\xff\xff\xff\xff",
        b"\x0a\xff\xff\xff\xff\x0f",  # length beyond the data
        b"\x0a\x05abc",  # truncated
        b"hello world",
        bytes(range(256)) * 10,
        b"\x0a\x04\x12\x02\x12\x00" + b"\x00" * 3,
    ],
)
async def test_garbage_protobuf_is_400(content):
    api = Otlp()
    response = await api.send(content=content)
    assert response.status_code == 400, response.text
    assert response.json()["error"]["code"] == "BAD_REQUEST" and not api.broker.messages


async def test_invalid_utf8_in_a_protobuf_string_is_400():
    api = Otlp()
    message = export([record()])
    raw = bytearray(message.SerializeToString())
    index = raw.index(b"hello")
    raw[index] = 0xFF
    assert (await api.send(content=bytes(raw))).status_code == 400


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"[]",
        b"null",
        b"\xff\xfe",
        b'{"resourceLogs": {}}',
        b'{"resourceLogs": [1]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [5]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"body": {"stringValue": "a", "intValue": 1}}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"traceId": "abc"}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"traceId": "zz' + b"0" * 30 + b'"}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"spanId": "00000000000000000000"}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"timeUnixNano": "-1"}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"timeUnixNano": "1' + b"0" * 30 + b'"}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"timeUnixNano": true}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"severityNumber": "LOUD"}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"body": {"intValue": "9223372036854775808"}}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"body": {"bytesValue": "!!!"}}]}]}]}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"attributes": [{"value": {}}]}]}]}]}',
        b'{"resourceLogs": [], "resourceLogs": []}',
        b'{"resourceLogs": [{"scopeLogs": [{"logRecords": [{"body": {"doubleValue": NaN}}]}]}]}',
        b"[" * 100_000,
        b'{"a":' * 100_000,
        b'{"resourceLogs":' + b"[" * 5_000 + b"]" * 5_000 + b"}",
        b'"' + b'\\"' * 200_000,
    ],
)
async def test_bad_json_is_400_and_never_crashes(content):
    api = Otlp()
    response = await api.send(content=content, kind=JS)
    assert response.status_code == 400, response.text
    assert not api.broker.messages


async def test_deeply_nested_json_any_value_is_a_record_rejection_not_a_crash():
    api = Otlp(config=settings(max_json_depth=16))
    value = {"stringValue": "x"}
    for _ in range(25):
        value = {"arrayValue": {"values": [value]}}
    response = await api.send(content=as_json(jbody(body=value)), kind=JS)
    assert response.status_code == 200
    assert response.json()["partialSuccess"]["rejectedLogRecords"] == "1"


@pytest.mark.parametrize("kind", ["text/plain", "", "application/xml", "multipart/form-data"])
async def test_unsupported_content_type_is_415(kind):
    api = Otlp()
    response = await api.send(content=b"{}", kind=kind)
    assert response.status_code == 415


async def test_oversized_bodies_are_413():
    api = Otlp(config=settings(max_request_bytes=2_048))
    response = await api.send(content=b"\x00" * 5_000)
    assert response.status_code == 413
    huge = export([record(body="a" * 100) for _ in range(30)])
    assert (await api.send(huge)).status_code == 413


async def test_too_many_records_is_413():
    api = Otlp(limits=IngestionLimits(max_otlp_records_per_request=50))
    assert (await api.send(export([record() for _ in range(50)]))).status_code == 200
    assert (await api.send(export([record() for _ in range(51)]))).status_code == 413
    assert len(api.events()) == 50


async def test_wrong_method_and_unrelated_paths_are_not_affected():
    api = Otlp()
    async with api.client() as client:
        assert (await client.get(OTLP_URL)).status_code == 405
        assert (await client.post("/v1/ingest/otlp/v1/traces", content=b"")).status_code == 404


# ---- The event loop stays free ------------------------------------------------------------


async def test_decoding_runs_off_the_event_loop(monkeypatch):
    threads = {}
    real = otlp.decode

    def spy(*args, **kwargs):
        threads[len(threads)] = threading.get_ident()
        return real(*args, **kwargs)

    monkeypatch.setattr(otlp, "decode", spy)
    api = Otlp()
    main = threading.get_ident()
    big = export([record(body="p" * 200) for _ in range(300)])
    assert len(big.SerializeToString()) > 32_768
    assert (await api.send(big)).status_code == 200
    gz = gzip.compress(export([record()]).SerializeToString())
    assert (await api.send(content=gz, headers={"Content-Encoding": "gzip"})).status_code == 200
    assert len(threads) == 2 and main not in threads.values()


async def test_other_requests_are_served_while_a_large_body_decodes():
    api = Otlp()
    big = export([record(body="p" * 300, attributes={f"k{i}": "v" for i in range(30)})
                  for _ in range(2_500)])
    gaps = []

    async def ticker(stop):
        last = asyncio.get_running_loop().time()
        while not stop.is_set():
            await asyncio.sleep(0.005)
            now = asyncio.get_running_loop().time()
            gaps.append(now - last)
            last = now

    stop = asyncio.Event()
    task = asyncio.ensure_future(ticker(stop))
    api.broker.gate = None
    response = await api.send(content=gzip.compress(big.SerializeToString()),
                              headers={"Content-Encoding": "gzip"})
    stop.set()
    await task
    assert response.status_code in (200, 413)
    assert gaps and max(gaps) < 0.5


# ---- Privacy and metrics --------------------------------------------------------------------


async def test_logs_errors_and_metrics_never_contain_tokens_or_event_data():
    import structlog

    api = Otlp()
    api.broker.error = RuntimeError(CANARY)
    with structlog.testing.capture_logs() as logs:
        responses = [
            await api.send(export([record(body=CANARY)])),
            await api.send(content=b"\x0a\x05" + CANARY.encode()),
            await api.send(content=as_json(jbody(body={"stringValue": "\x00" + CANARY})), kind=JS),
            await api.send(export([record()]), token="wrong-" + CANARY),
        ]
    assert logs
    assert CANARY not in json.dumps(logs, default=str)
    assert all(CANARY not in r.text for r in responses)
    api.broker.error = None
    await api.send(export([record(body=CANARY, attributes={CANARY: "x" * 20_000})]))
    async with api.client() as client:
        text = (await client.get("/metrics")).text
    assert CANARY not in text and str(api.who.tenant_id) not in text
    assert 'format="protobuf"' in text


async def test_error_responses_use_the_common_shape_with_a_request_id():
    api = Otlp()
    response = await api.send(content=b"junk")
    error = response.json()
    assert set(error) == {"error", "request_id"}
    assert error["request_id"] == response.headers["x-request-id"]
    assert uuid.UUID(str(api.who.project_id)) and str(api.who.project_id) not in response.text


# ---- Amplification and memory (review round 2) ---------------------------------------------


async def test_a_large_resource_repeated_per_record_is_rejected_not_multiplied():
    api = Otlp()
    message = export([record(body="a") for _ in range(400)], resource={"service.name": "s", "blob": "x" * 30_000})
    response = await api.send(message)
    assert response.status_code == 200
    partial = ExportLogsServiceResponse.FromString(response.content).partial_success
    assert partial.rejected_log_records == 400 and "resource_too_large" in partial.error_message
    assert not api.broker.messages


async def test_the_byte_quota_is_charged_for_what_is_stored_not_only_for_the_wire():
    from tests.ingestion.test_ingestion_api import quota

    # 6 KB resource (allowed) x 200 records = 1.2 MB stored from a ~7 KB request.
    big = {"service.name": "s", "blob": "x" * 6_000}
    message = export([record(body="a") for _ in range(200)], resource=big)
    assert len(message.SerializeToString()) < 20_000
    tight = Otlp(principal(quota=quota(bytes_per_second=10_000, burst_seconds=10)))  # 100 KB burst
    response = await tight.send(message)
    assert response.status_code == 413 and not tight.broker.messages
    roomy = Otlp(principal(quota=quota(bytes_per_second=1_000_000, burst_seconds=10)))
    assert (await roomy.send(message)).status_code == 200
    # a second one right after is limited by what the first really used
    second = Otlp(principal(quota=quota(bytes_per_second=200_000, burst_seconds=10)))  # 2 MB burst
    assert (await second.send(message)).status_code == 200
    assert (await second.send(message)).status_code == 429


def test_the_wire_scan_refuses_huge_record_counts_without_building_objects():
    from tests.review2.test_ingestion_usage_review import _empty_records_protobuf

    body = _empty_records_protobuf(60_000)
    with pytest.raises(Exception) as caught:
        otlp.scan_protobuf(body, max_records=10_000, max_nodes=200_000)
    assert caught.value.status == 413
    otlp.scan_protobuf(_empty_records_protobuf(10_000), max_records=10_000, max_nodes=200_000)
    with pytest.raises(Exception) as caught:  # nested values count too
        otlp.scan_protobuf(nested_protobuf(60), max_records=10, max_nodes=100)
    assert caught.value.status == 413
    for junk in (b"\xff\xff", b"\x0a\xff\xff\xff\xff\x0f", b"\x0a\x05abc", b"\x0b"):
        otlp.scan_protobuf(junk, max_records=1, max_nodes=1)  # never raises: the parser decides


async def test_a_gzip_bomb_of_empty_protobuf_records_is_413():
    from tests.review2.test_ingestion_usage_review import _empty_records_protobuf

    api = Otlp()
    bomb = gzip.compress(_empty_records_protobuf(1_500_000))  # ~3 MB decoded, a few KB on the wire
    response = await api.send(content=bomb, headers={"Content-Encoding": "gzip"})
    assert response.status_code == 413 and not api.broker.messages


async def test_native_batch_id_depends_on_content_and_is_stable_for_a_true_retry():
    api = Api()
    headers = {"Idempotency-Key": "k"}
    one = await api.post(batch({"m": 1}), headers=headers)
    other = await api.post(batch({"m": 2}), headers=headers)
    again = await api.post(batch({"m": 1}), headers=headers)
    assert one.json()["batch_id"] == again.json()["batch_id"] != other.json()["batch_id"]
