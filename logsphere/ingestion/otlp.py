"""OTLP/HTTP logs: decoding and mapping to platform events. Pure and synchronous.

Everything here runs on a worker thread for large bodies (see main.py). Nothing
here repeats customer data in an error message.

Failure model (explicit choice): request level problems (bad encoding, malformed
protobuf or JSON, wrong id lengths, int64 out of range, too many records) refuse the
whole request with a 4xx and publish nothing. Record level problems that the sender
cannot fix by retrying (the event is too large, too deep, has too many fields) reject
only that record and are reported through ExportLogsPartialSuccess; the other records
are accepted. Recoverable defects (NUL characters, control characters or empty or
over-long attribute names) are repaired, not rejected, like the Python SDK does.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import uuid
import zlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from logsphere.contracts.errors import BadRequest, PayloadTooLarge
from logsphere.ingestion.validation import (
    _check_nesting,
    _no_constants,
    _unique_keys,
    event_problem,
    is_environment,
)

OTLP_PATH = "/v1/ingest/otlp/v1/logs"
PROTOBUF = "application/x-protobuf"
JSON = "application/json"

MAX_KEY_LENGTH = 256
TRUNCATED = "[TRUNCATED]"
DEFAULT_ENVIRONMENT = "production"
ENVIRONMENT_HEADER = "x-logsphere-environment"
# Resource attributes that name the environment, most specific first.
_ENVIRONMENT_ATTRIBUTES = ("deployment.environment.name", "deployment.environment")

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_INT64 = (-(2**63), 2**63 - 1)
_UINT64_MAX = 2**64 - 1
_SEVERITY_NAMES = ("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_HEX = re.compile(r"[0-9a-fA-F]*")
# JSON enum spelling of SeverityNumber, e.g. SEVERITY_NUMBER_WARN2.
_SEVERITY_ENUM = re.compile(r"SEVERITY_NUMBER_(TRACE|DEBUG|INFO|WARN|ERROR|FATAL)([234]?)")
_ABSENT: Any = object()


class UnsupportedMediaType(BadRequest):
    """415. A BadRequest subclass so that metrics count it as bad_request."""

    status = 415
    code = "UNSUPPORTED_MEDIA_TYPE"


class Reject(Exception):
    """One record cannot be accepted; the reason is a fixed word."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def malformed(what: str = "OTLP request is malformed") -> BadRequest:
    return BadRequest(what)


# ---- gzip ----------------------------------------------------------------------


def gunzip(body: bytes, *, max_output: int, max_ratio: int) -> bytes:
    """Decompress a single gzip member, never producing more than the allowed size.

    The allowance is the smaller of the hard cap and max_ratio times the compressed
    size (at least 64 KiB so tiny valid bodies work). Output is produced in bounded
    pieces, so a bomb costs at most the allowance in memory and time.
    """
    allowed = min(max_output, max(len(body) * max_ratio, 65_536))
    decompressor = zlib.decompressobj(wbits=31)  # gzip only; zlib and raw are refused
    pieces: list[bytes] = []
    total = 0
    data = body
    try:
        while data and not decompressor.eof:
            piece = decompressor.decompress(data, min(1 << 20, allowed - total + 1))
            total += len(piece)
            if total > allowed:
                raise PayloadTooLarge("The decompressed request is too large")
            if piece:
                pieces.append(piece)
            data = decompressor.unconsumed_tail
            if not piece and not data:
                break
    except zlib.error:
        raise malformed("Request body is not valid gzip") from None
    if not decompressor.eof:
        raise malformed("Request body is not valid gzip")
    if decompressor.unused_data:
        raise malformed("Request body has data after the gzip stream")
    return b"".join(pieces)


# ---- value helpers ---------------------------------------------------------------


def _clean_text(value: str) -> str:
    if "\x00" in value:
        value = value.replace("\x00", "�")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate from JSON
        value = value.encode("utf-8", "replace").decode("utf-8")
    return value


def _clean_key(key: str) -> str:
    too_long = len(key) > MAX_KEY_LENGTH
    text = _CONTROL.sub("_", key[:MAX_KEY_LENGTH])
    text = text.encode("utf-8", "replace").decode("utf-8")
    if too_long:
        return text[: MAX_KEY_LENGTH - len(TRUNCATED)] + TRUNCATED
    return text or "_empty"


def _assemble(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    """An object from key/value pairs. Keys that collide are all kept (~2, ~3, ...)."""
    result: dict[str, Any] = {}
    repeats: dict[str, int] = {}
    for key, value in pairs:
        name = _clean_key(key)
        if name in result:
            base, number = name, repeats.get(name, 1)
            while name in result:
                number += 1
                name = base[: MAX_KEY_LENGTH - len(f"~{number}")] + f"~{number}"
            repeats[base] = number
        result[name] = value
    return result


def _double(value: float) -> Any:
    # Not representable in the events' JSON: keep the information as text.
    if math.isfinite(value):
        return value
    return "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")


def _int64(value: int) -> int:
    if not _INT64[0] <= value <= _INT64[1]:
        raise malformed("An integer value is outside the int64 range")
    return value


def _hex_id(raw: bytes | str, length: int) -> str | None:
    """Lowercase hex id, or None when empty or all zero (invalid per the OTLP spec)."""
    if isinstance(raw, bytes):
        text = raw.hex()
    else:
        text = raw.lower()
        if not _HEX.fullmatch(text):
            raise malformed("trace_id and span_id must be hexadecimal")
    if not text:
        return None
    if len(text) != length * 2:
        raise malformed("trace_id must be 16 bytes and span_id 8 bytes")
    return None if not text.strip("0") else text


def _iso(unix_nano: int) -> str:
    return (_EPOCH + timedelta(microseconds=unix_nano // 1000)).isoformat()


def _severity_level(number: int, text: str | None) -> str | None:
    if 1 <= number <= 24:
        return _SEVERITY_NAMES[(number - 1) // 4]
    return text or None


# ---- readers: protobuf and JSON are turned into the same neutral shapes ----------


@dataclass
class Rec:
    time_ns: int = 0
    observed_ns: int = 0
    severity_number: int = 0
    severity_text: str = ""
    body: Any = _ABSENT
    attributes: dict[str, Any] = field(default_factory=dict)
    trace_id: str | None = None
    span_id: str | None = None
    flags: int = 0
    dropped: int = 0
    event_name: str = ""


@dataclass
class Group:
    """One resource and scope with its records. error: every record is rejected."""

    resource: dict[str, Any]
    scope: dict[str, Any]
    records: list[Rec | Reject]
    error: str | None = None


class _Reader:
    def __init__(self, max_depth: int, max_records: int) -> None:
        self.max_depth = max_depth
        self.max_records = max_records
        self.records = 0

    def count(self, n: int = 1) -> None:
        self.records += n
        if self.records > self.max_records:
            raise PayloadTooLarge("The request has too many log records")

    def deep(self, depth: int) -> None:
        if depth > self.max_depth:
            raise Reject("too_deeply_nested")


class _ProtobufReader(_Reader):
    def any(self, value: Any, depth: int) -> Any:
        self.deep(depth)
        kind = value.WhichOneof("value")
        if kind is None:
            return None
        if kind == "string_value":
            return _clean_text(value.string_value)
        if kind == "bool_value":
            return value.bool_value
        if kind == "int_value":
            return value.int_value
        if kind == "double_value":
            return _double(value.double_value)
        if kind == "bytes_value":
            return base64.b64encode(value.bytes_value).decode("ascii")
        if kind == "array_value":
            return [self.any(item, depth + 1) for item in value.array_value.values]
        return _assemble((kv.key, self.any(kv.value, depth + 1)) for kv in value.kvlist_value.values)

    def attrs(self, pairs: Any) -> dict[str, Any]:
        return _assemble((kv.key, self.any(kv.value, 2)) for kv in pairs)

    def read(self, request: Any) -> Iterator[Group]:
        for resource_logs in request.resource_logs:
            resource, error = self._guarded(self.attrs, resource_logs.resource.attributes)
            for scope_logs in resource_logs.scope_logs:
                scope: dict[str, Any] = {}
                s = scope_logs.scope
                if s.name:
                    scope["name"] = _clean_text(s.name)
                if s.version:
                    scope["version"] = _clean_text(s.version)
                scope_attrs, scope_error = self._guarded(self.attrs, s.attributes)
                if scope_attrs:
                    scope["attributes"] = scope_attrs
                self.count(len(scope_logs.log_records))
                yield Group(
                    resource,
                    scope,
                    [self.record(r) for r in scope_logs.log_records],
                    error or scope_error,
                )

    def _guarded(self, function: Callable[[Any], dict[str, Any]], pairs: Any) -> tuple[dict, str | None]:
        try:
            return function(pairs), None
        except Reject as exc:
            return {}, exc.reason

    def record(self, r: Any) -> Rec | Reject:
        try:
            body = self.any(r.body, 1) if r.HasField("body") else _ABSENT
            return Rec(
                time_ns=r.time_unix_nano,
                observed_ns=r.observed_time_unix_nano,
                severity_number=_int64(int(r.severity_number)),
                severity_text=_clean_text(r.severity_text),
                body=body,
                attributes=self.attrs(r.attributes),
                trace_id=_hex_id(r.trace_id, 16),
                span_id=_hex_id(r.span_id, 8),
                flags=r.flags,
                dropped=r.dropped_attributes_count,
                event_name=_clean_text(r.event_name),
            )
        except Reject as exc:
            return exc


def _object(value: Any) -> dict:
    if not isinstance(value, dict):
        raise malformed()
    return value


def _array(value: Any) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise malformed()
    return value


def _pick(obj: dict, camel: str, snake: str) -> Any:
    """OTLP/JSON uses lowerCamelCase; protobuf JSON parsers also accept the proto names."""
    if camel in obj:
        return obj[camel]
    return obj.get(snake)


def _u64(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, bool):
        raise malformed()
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, str):
        if not (value.isascii() and value.isdigit()) or len(value) > 20:
            raise malformed("A timestamp or counter is not an unsigned integer")
        value = int(value)
    if not isinstance(value, int) or not 0 <= value <= _UINT64_MAX:
        raise malformed("A timestamp or counter is not an unsigned integer")
    return value


def _text(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise malformed()
    return _clean_text(value)


class _JsonReader(_Reader):
    def any(self, value: Any, depth: int) -> Any:
        self.deep(depth)
        value = _object(value)
        if not value:
            return None
        kinds = [
            k
            for k in (
                "stringValue", "string_value", "boolValue", "bool_value", "intValue",
                "int_value", "doubleValue", "double_value", "arrayValue", "array_value",
                "kvlistValue", "kvlist_value", "bytesValue", "bytes_value",
            )
            if k in value
        ]
        if len(kinds) != 1 or len(value) != 1:
            raise malformed("An AnyValue must hold exactly one value")
        kind, item = kinds[0].replace("_", "").lower(), value[kinds[0]]
        if kind == "stringvalue":
            return _text(item) if item is not None else ""
        if kind == "boolvalue":
            if not isinstance(item, bool):
                raise malformed()
            return item
        if kind == "intvalue":
            if isinstance(item, str) and item.lstrip("-").isascii() and item.lstrip("-").isdigit():
                return _int64(int(item))
            if isinstance(item, int) and not isinstance(item, bool):
                return _int64(item)
            raise malformed("intValue must be an integer or a decimal string")
        if kind == "doublevalue":
            if isinstance(item, str) and item in ("NaN", "Infinity", "-Infinity"):
                return item
            if isinstance(item, (int, float)) and not isinstance(item, bool):
                return _double(float(item))
            raise malformed()
        if kind == "bytesvalue":
            try:
                raw = base64.b64decode(item, validate=True) if isinstance(item, str) else None
            except (binascii.Error, ValueError):
                raw = None
            if raw is None:
                raise malformed("bytesValue must be base64")
            return base64.b64encode(raw).decode("ascii")
        if kind == "arrayvalue":
            items = _array(_pick(_object(item), "values", "values"))
            return [self.any(x, depth + 1) for x in items]
        pairs = _array(_pick(_object(item), "values", "values"))
        return _assemble(self._pairs(pairs, depth + 1))

    def _pairs(self, pairs: list, depth: int) -> Iterator[tuple[str, Any]]:
        for pair in pairs:
            pair = _object(pair)
            key = pair.get("key")
            if not isinstance(key, str):
                raise malformed("An attribute needs a string key")
            yield key, (self.any(pair["value"], depth) if pair.get("value") is not None else None)

    def attrs(self, raw: Any) -> dict[str, Any]:
        return _assemble(self._pairs(_array(raw), 2))

    def _guarded(self, raw: Any) -> tuple[dict, str | None]:
        try:
            return self.attrs(raw), None
        except Reject as exc:
            return {}, exc.reason

    def read(self, request: dict) -> Iterator[Group]:
        for resource_logs in _array(_pick(request, "resourceLogs", "resource_logs")):
            resource_logs = _object(resource_logs)
            resource_obj = resource_logs.get("resource")
            resource, error = self._guarded(
                _object(resource_obj).get("attributes") if resource_obj is not None else None
            )
            for scope_logs in _array(_pick(resource_logs, "scopeLogs", "scope_logs")):
                scope_logs = _object(scope_logs)
                scope: dict[str, Any] = {}
                scope_obj = _object(scope_logs.get("scope") or {})
                if scope_obj.get("name"):
                    scope["name"] = _text(scope_obj["name"])
                if scope_obj.get("version"):
                    scope["version"] = _text(scope_obj["version"])
                scope_attrs, scope_error = self._guarded(scope_obj.get("attributes"))
                if scope_attrs:
                    scope["attributes"] = scope_attrs
                raw_records = _array(_pick(scope_logs, "logRecords", "log_records"))
                self.count(len(raw_records))
                yield Group(
                    resource,
                    scope,
                    [self.record(_object(r)) for r in raw_records],
                    error or scope_error,
                )

    def record(self, r: dict) -> Rec | Reject:
        try:
            severity = _pick(r, "severityNumber", "severity_number")
            if isinstance(severity, str):
                named = _SEVERITY_ENUM.fullmatch(severity)
                if named:
                    severity = _SEVERITY_NAMES.index(named.group(1)) * 4 + 1 + int(named.group(2) or 1) - 1
                elif severity == "SEVERITY_NUMBER_UNSPECIFIED":
                    severity = 0
                elif severity.isascii() and severity.isdigit():
                    severity = int(severity)
                else:
                    raise malformed("Unknown severityNumber")
            if severity is None:
                severity = 0
            if isinstance(severity, bool) or not isinstance(severity, int):
                raise malformed("severityNumber must be an enum value")
            body_raw = r.get("body")
            body = self.any(body_raw, 1) if body_raw is not None else _ABSENT
            return Rec(
                time_ns=_u64(_pick(r, "timeUnixNano", "time_unix_nano")),
                observed_ns=_u64(_pick(r, "observedTimeUnixNano", "observed_time_unix_nano")),
                severity_number=severity,
                severity_text=_text(_pick(r, "severityText", "severity_text")),
                body=body,
                attributes=self.attrs(r.get("attributes")),
                trace_id=_hex_id(_text(_pick(r, "traceId", "trace_id")), 16),
                span_id=_hex_id(_text(_pick(r, "spanId", "span_id")), 8),
                flags=_u64(r.get("flags")),
                dropped=_u64(_pick(r, "droppedAttributesCount", "dropped_attributes_count")),
                event_name=_text(_pick(r, "eventName", "event_name")),
            )
        except Reject as exc:
            return exc


# ---- mapping to the platform event -----------------------------------------------


def _event(resource: dict[str, Any], scope: dict[str, Any], rec: Rec) -> dict[str, Any]:
    """The platform event. service.name is promoted to "service" and not repeated."""
    event: dict[str, Any] = {}
    nanos = rec.time_ns or rec.observed_ns
    if nanos:
        event["timestamp"] = _iso(nanos)
        if nanos % 1000:
            event["timestamp_ns"] = str(nanos)
    level = _severity_level(rec.severity_number, rec.severity_text)
    if level:
        event["level"] = level
    body = rec.body
    if body is not _ABSENT and body is not None:
        if isinstance(body, (dict, list)):
            event["message"] = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
            event["body"] = body
        else:
            event["message"] = body
    service = resource.get("service.name")
    rest = resource
    if isinstance(service, str) and service:
        event["service"] = service
        rest = {k: v for k, v in resource.items() if k != "service.name"}
    if rec.trace_id:
        event["trace_id"] = rec.trace_id
    if rec.span_id:
        event["span_id"] = rec.span_id
    if rec.attributes:
        event["attributes"] = rec.attributes
    if rest:
        event["resource"] = rest
    if scope:
        event["scope"] = scope
    if rec.severity_number:
        event["severity_number"] = rec.severity_number
    if rec.severity_text and rec.severity_text != level:
        event["severity_text"] = rec.severity_text
    if rec.time_ns and rec.observed_ns:
        event["observed_timestamp"] = _iso(rec.observed_ns)
    if rec.flags:
        event["flags"] = rec.flags
    if rec.dropped:
        event["dropped_attributes_count"] = rec.dropped
    if rec.event_name:
        event["event_name"] = rec.event_name
    return event


def _resource_environment(resource: dict[str, Any]) -> str | None:
    for name in _ENVIRONMENT_ATTRIBUTES:
        value = resource.get(name)
        if isinstance(value, str) and value:
            return value
    return None


def event_ids(project: uuid.UUID, events: list[dict[str, Any]]) -> list[str]:
    """Deterministic ids from content, so a retried request produces the same ids.

    The content digest includes resource, scope and timestamps. Identical records
    within one request get an occurrence number so that real repeats are kept.
    Limit: identical records without any timestamp, sent in separate requests, share
    an id and are stored once.
    """
    seen: Counter[str] = Counter()
    ids = []
    for event in events:
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
        occurrence = seen[digest]
        seen[digest] += 1
        ids.append(str(uuid.uuid5(project, f"otlp-event\n{digest}\n{occurrence}")))
    return ids


@dataclass
class Decoded:
    """Accepted events by environment (in first-seen order) and what was refused."""

    by_environment: dict[str, list[dict[str, Any]]]
    rejected: Counter[str]
    total_records: int
    # Encoded size of every accepted event, same order as by_environment.
    sizes: dict[str, list[int]] = field(default_factory=dict)
    event_bytes: int = 0

    @property
    def accepted(self) -> int:
        return sum(len(v) for v in self.by_environment.values())

    @property
    def rejected_count(self) -> int:
        return sum(self.rejected.values())



# ---- cheap pre-scan of the protobuf wire format ---------------------------------------

# (message type, field number) -> type of the nested message, for the OTLP logs request.
_SCHEMA: dict[str, dict[int, str]] = {
    "Req": {1: "ResourceLogs"},
    "ResourceLogs": {1: "Resource", 2: "ScopeLogs"},
    "Resource": {1: "KeyValue"},
    "ScopeLogs": {1: "Scope", 2: "LogRecord"},
    "Scope": {3: "KeyValue"},
    "LogRecord": {5: "AnyValue", 6: "KeyValue"},
    "KeyValue": {2: "AnyValue"},
    "AnyValue": {5: "ArrayValue", 6: "KeyValueList"},
    "ArrayValue": {1: "AnyValue"},
    "KeyValueList": {1: "KeyValue"},
}
_MAX_SCAN_DEPTH = 100


def scan_protobuf(body: bytes, *, max_records: int, max_nodes: int) -> None:
    """Count records and nested messages without building any objects.

    ParseFromString materialises the whole message (about 70 bytes of memory per
    2-byte record), so limits applied after it come too late. Raises PayloadTooLarge
    over the limits. Anything unusual (bad varint, odd wire type, too deep) just stops
    the scan: the real parser then refuses it with a proper error.
    """
    view = memoryview(body)
    records = nodes = 0
    stack = [("Req", 0, len(body))]
    pos = 0
    while stack:
        kind, pos, end = stack.pop()
        schema = _SCHEMA[kind]
        while pos < end:
            tag = 0
            shift = 0
            while True:  # varint
                if pos >= end or shift > 63:
                    return
                byte = view[pos]
                pos += 1
                tag |= (byte & 0x7F) << shift
                if byte < 0x80:
                    break
                shift += 7
            wire = tag & 7
            if wire == 0:
                while True:
                    if pos >= end:
                        return
                    byte = view[pos]
                    pos += 1
                    if byte < 0x80:
                        break
            elif wire == 1:
                pos += 8
            elif wire == 5:
                pos += 4
            elif wire == 2:
                length = 0
                shift = 0
                while True:
                    if pos >= end or shift > 63:
                        return
                    byte = view[pos]
                    pos += 1
                    length |= (byte & 0x7F) << shift
                    if byte < 0x80:
                        break
                    shift += 7
                if pos + length > end:
                    return
                child = schema.get(tag >> 3)
                if child is not None:
                    nodes += 1
                    if child == "LogRecord":
                        records += 1
                        if records > max_records:
                            raise PayloadTooLarge("The request has too many log records")
                    if nodes > max_nodes:
                        raise PayloadTooLarge("The request has too many nested values")
                    if len(stack) >= _MAX_SCAN_DEPTH:
                        return
                    stack.append((kind, pos + length, end))  # resume after the child
                    stack.append((child, pos, pos + length))
                    break
                pos += length
            else:
                return
            if pos > end:
                return
        # (falls out of the while when the message is finished)


def decode(
    body: bytes,
    kind: str,
    *,
    environment: str | None,
    max_event_bytes: int,
    max_depth: int,
    max_key_length: int,
    max_fields: int,
    max_records: int,
    max_resource_bytes: int = 8192,
    max_total_event_bytes: int = 8 * 1024 * 1024,
) -> Decoded:
    """Parse, map and validate. Raises BadRequest/PayloadTooLarge for the whole request."""
    if kind == PROTOBUF:
        from google.protobuf.message import DecodeError
        from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
            ExportLogsServiceRequest,
        )

        scan_protobuf(body, max_records=max_records, max_nodes=max_records * 20)
        request = ExportLogsServiceRequest()
        try:
            request.ParseFromString(body)
        except (DecodeError, RuntimeError, ValueError, RecursionError):
            raise malformed("Request body is not a valid OTLP protobuf message") from None
        groups = _ProtobufReader(max_depth, max_records).read(request)
    else:
        _check_nesting(body, 128)
        try:
            text = body.decode("utf-8")
            payload = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_constants)
        except UnicodeDecodeError:
            raise malformed("Request body must be UTF-8") from None
        except (ValueError, RecursionError):
            raise malformed("Request body is not valid JSON") from None
        groups = _JsonReader(max_depth, max_records).read(_object(payload))

    by_environment: dict[str, list[dict[str, Any]]] = {}
    sizes: dict[str, list[int]] = {}
    event_bytes = 0
    rejected: Counter[str] = Counter()
    total = 0
    for group in groups:
        if group.error is None and len(group.records) > 1:
            # Every event carries a copy of its resource and scope: bound that multiplier.
            context = len(json.dumps([group.resource, group.scope], ensure_ascii=False))
            if context > max_resource_bytes:
                group.error = "resource_too_large"
        env = environment
        if env is None:
            env = _resource_environment(group.resource) or DEFAULT_ENVIRONMENT
        env_ok = is_environment(env)
        for item in group.records:
            total += 1
            reason: str | None = None
            event: dict[str, Any] = {}
            if group.error is not None:
                reason = group.error
            elif isinstance(item, Reject):
                reason = item.reason
            elif not env_ok:
                reason = "invalid_environment"
            else:
                event = _event(group.resource, group.scope, item)
                reason = event_problem(
                    event,
                    max_bytes=max_event_bytes,
                    max_depth=max_depth,
                    max_key_length=max_key_length,
                    max_fields=max_fields,
                )
            size = 0
            if reason is None:
                size = len(json.dumps(event, ensure_ascii=False).encode("utf-8"))
                event_bytes += size
                if event_bytes > max_total_event_bytes:
                    raise PayloadTooLarge("The decoded events are too large")
                by_environment.setdefault(env, []).append(event)
                sizes.setdefault(env, []).append(size)
            else:
                rejected[reason] += 1
    return Decoded(by_environment, rejected, total, sizes, event_bytes)


def partial_message(rejected: Counter[str]) -> str:
    parts = ", ".join(f"{reason} ({count})" for reason, count in sorted(rejected.items()))
    return f"{sum(rejected.values())} log records were rejected and must not be retried: {parts}"


def response_body(kind: str, rejected: Counter[str]) -> bytes:
    """ExportLogsServiceResponse in the request's own encoding."""
    count = sum(rejected.values())
    if kind == PROTOBUF:
        from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import (
            ExportLogsPartialSuccess,
            ExportLogsServiceResponse,
        )

        response = ExportLogsServiceResponse()
        if count:
            response.partial_success.CopyFrom(
                ExportLogsPartialSuccess(
                    rejected_log_records=count, error_message=partial_message(rejected)
                )
            )
        return response.SerializeToString()
    if not count:
        return b"{}"
    return json.dumps(
        {
            "partialSuccess": {
                "rejectedLogRecords": str(count),  # int64 is a string in OTLP/JSON
                "errorMessage": partial_message(rejected),
            }
        }
    ).encode("ascii")
