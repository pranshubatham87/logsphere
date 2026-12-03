"""Rules that every LogStore adapter must apply identically."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

from logsphere.contracts.errors import BadRequest, PermanentStorageError
from logsphere.contracts.models import ProcessedEvent, Severity
from logsphere.contracts.query import (
    AGGREGATE_GROUP_FIELDS,
    ATTRIBUTE_PATH_RE,
    ATTRIBUTE_PREFIX,
    MAX_AGGREGATE_BUCKETS,
    LogQuery,
)

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MICROSECOND = timedelta(microseconds=1)

INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1

# Top level fields reported by fields(), in the order they are listed.
DISCOVERABLE_TOP_LEVEL = (
    "level", "service", "environment", "message", "trace_id", "span_id", "request_id", "event_id",
)
MAX_FIELDS_LIMIT = 1000
# Attribute paths indexed per event for fields().
MAX_FIELDS_PER_EVENT = 512
MAX_INTERVAL_SECONDS = 366 * 24 * 3600


def to_micros(value: datetime) -> int:
    if value.tzinfo is None or value.utcoffset() is None:
        raise PermanentStorageError("timestamps must be timezone aware")
    return (value - EPOCH) // _MICROSECOND


def query_micros(value: datetime) -> int:
    """Like to_micros, for query parameters: a naive value is read as UTC."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return (value - EPOCH) // _MICROSECOND


def from_micros(value: int) -> datetime:
    return EPOCH + timedelta(microseconds=value)


def dump_attributes(attributes: dict[str, Any]) -> str:
    """Strict JSON. NaN or unencodable text would poison later queries."""
    try:
        text = json.dumps(attributes, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        text.encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise PermanentStorageError(f"attributes cannot be stored ({type(exc).__name__})") from None
    return text


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "array"
    return "object"


def attribute_fields(attributes: dict[str, Any]) -> list[tuple[str, str]]:
    """(queryable name, type) for each leaf. Keys that a Filter cannot address are left out."""
    found: list[tuple[str, str]] = []
    stack: list[tuple[str, dict[str, Any]]] = [("", attributes)]
    while stack and len(found) < MAX_FIELDS_PER_EVENT:
        prefix, node = stack.pop()
        for key, value in node.items():
            path = f"{prefix}{key}"
            # A key with a dot would read as a nested path, so it is not addressable.
            if "." in key or not ATTRIBUTE_PATH_RE.fullmatch(path):
                continue
            if isinstance(value, dict) and value:
                stack.append((f"{path}.", value))
            else:
                found.append((ATTRIBUTE_PREFIX + path, _type_name(value)))
                if len(found) >= MAX_FIELDS_PER_EVENT:
                    break
    return found


def first_per_identity(events: Sequence[ProcessedEvent]) -> list[ProcessedEvent]:
    """Drop repeats of (tenant, project, event_id) inside one batch; the first wins."""
    unique: dict[tuple[Any, Any, str], ProcessedEvent] = {}
    for event in events:
        unique.setdefault((event.tenant_id, event.project_id, event.event_id), event)
    return list(unique.values())


def check_aggregate(query: LogQuery, interval_seconds: int, group_by: str | None) -> None:
    if isinstance(interval_seconds, bool) or not 1 <= interval_seconds <= MAX_INTERVAL_SECONDS:
        raise BadRequest("Unsupported aggregation interval")
    if group_by is not None and group_by not in AGGREGATE_GROUP_FIELDS:
        raise BadRequest("Unsupported group_by field")
    interval = interval_seconds * 1_000_000
    start, last = query_micros(query.start), query_micros(query.end) - 1
    if last // interval - start // interval + 1 > MAX_AGGREGATE_BUCKETS:
        raise too_many_buckets()


def too_many_buckets() -> BadRequest:
    return BadRequest("Too many aggregation buckets; use a larger interval or a narrower range")


def event_from_row(row: Sequence[Any], attributes: str) -> ProcessedEvent:
    """row follows EVENT_COLUMNS with times in epoch microseconds."""
    (
        tenant_id, project_id, event_id, batch_id, environment, timestamp, received_at,
        ingested_at, expires_at, level, level_original, service, message, trace_id, span_id,
        request_id, raw_event,
    ) = row
    return ProcessedEvent(
        tenant_id=tenant_id,
        project_id=project_id,
        event_id=event_id,
        batch_id=batch_id,
        environment=environment,
        timestamp=from_micros(timestamp),
        received_at=from_micros(received_at),
        ingested_at=from_micros(ingested_at),
        expires_at=from_micros(expires_at),
        level=Severity(level),
        level_original=level_original,
        service=service,
        message=message,
        trace_id=trace_id,
        span_id=span_id,
        request_id=request_id,
        attributes=json.loads(attributes),
        raw_event=raw_event,
    )
