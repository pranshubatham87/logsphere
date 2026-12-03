"""Turn a customer's JSON object into a canonical, redacted ProcessedEvent.

Pipeline order matters: sanitize (bound and clean) -> redact -> extract fields ->
truncate. Every stored field is derived from the redacted copy.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from logsphere.common.redaction import build_key_set, redact, redact_text
from logsphere.contracts.models import (
    EnvelopeEvent,
    EventEnvelope,
    FieldMapping,
    ProcessedEvent,
    Severity,
)
from logsphere.processing.sanitize import PathTree, clean_text, path_tree, sanitize
from logsphere.processing.timestamps import parse_timestamp

MAX_MESSAGE = 32_768
MAX_SERVICE = 256
MAX_IDENTIFIER = 256
MAX_LEVEL_ORIGINAL = 64
MAX_KEY = 256
MAX_ATTRIBUTE_STRING = 8192
MAX_ATTRIBUTES_BYTES = 65_536
MAX_RAW_EVENT = 65_536
MAX_RETENTION_DAYS = 36_500
MAX_PATH = 512
# Reserved attribute for marks made by the platform; customers cannot set it.
PLATFORM_KEY = "_logsphere"

DEFAULT_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "@timestamp", "time", "ts", "datetime", "event_time", "eventTime"),
    "level": (
        "level", "severity", "log_level", "loglevel", "logLevel", "levelname", "lvl",
        "log.level", "severityText",
    ),
    "message": ("message", "msg", "log", "text", "body", "event"),
    "service": (
        "service", "service_name", "serviceName", "service.name", "app", "application",
        "application_name",
    ),
    "trace_id": ("trace_id", "traceId", "traceid", "trace.id"),
    "span_id": ("span_id", "spanId", "spanid", "span.id"),
    "request_id": ("request_id", "requestId", "req_id"),
}

SEVERITY_ALIASES: dict[str, Severity] = {
    "trace": Severity.TRACE,
    "finest": Severity.TRACE,
    "verbose": Severity.TRACE,
    "debug": Severity.DEBUG,
    "info": Severity.INFO,
    "information": Severity.INFO,
    "informational": Severity.INFO,
    "warn": Severity.WARN,
    "warning": Severity.WARN,
    "error": Severity.ERROR,
    "err": Severity.ERROR,
    "severe": Severity.ERROR,
    "fatal": Severity.FATAL,
    "critical": Severity.FATAL,
    "crit": Severity.FATAL,
}

_Path = tuple[str, ...]


def map_severity(value: str) -> Severity:
    return SEVERITY_ALIASES.get(value.strip().lower(), Severity.UNKNOWN)


def _resolve(data: dict[str, Any], dotted: str) -> tuple[_Path, Any] | None:
    """A literal key wins; otherwise walk the dotted path through objects and arrays."""
    if not dotted or len(dotted) > MAX_PATH:
        return None
    if dotted in data:
        return (dotted,), data[dotted]
    node: Any = data
    parts = tuple(dotted.split("."))
    for part in parts:
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isascii() and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return parts, node


def _remove(data: dict[str, Any], path: _Path) -> None:
    """Delete a consumed value and any object it leaves empty. Arrays are kept whole."""
    parents: list[dict[str, Any]] = []
    node: Any = data
    for part in path[:-1]:
        if not isinstance(node, dict) or part not in node:
            return
        parents.append(node)
        node = node[part]
    if not isinstance(node, dict):
        return
    node.pop(path[-1], None)
    for parent, part in zip(reversed(parents), reversed(path[:-1]), strict=True):
        if parent[part]:
            break
        del parent[part]


def _merge_nested_attributes(attributes: dict[str, Any]) -> bool:
    """Lift a top level "attributes" object (as the SDK sends) into the attributes.

    A key that is already taken keeps its top level value; the nested one is stored
    as "<key>_nested". Returns whether that happened.
    """
    if not isinstance(attributes.get("attributes"), dict):
        return False
    collided = False
    for key, value in attributes.pop("attributes").items():
        name = f"{PLATFORM_KEY}_customer" if key == PLATFORM_KEY else key
        if name in attributes:
            collided = True
            base = f"{name[: MAX_KEY - 16]}_nested"
            name, number = base, 1
            while name in attributes:
                number += 1
                name = f"{base}{number}"
        attributes[name] = value
    return collided


def _scalar_text(value: Any) -> str | None:
    if isinstance(value, str):
        return value or None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return None


class _Extractor:
    def __init__(self, data: dict[str, Any], mapping: FieldMapping | None) -> None:
        self.data = data
        self.mapping = mapping
        self.consumed: list[_Path] = []

    def take(self, field: str, convert: Callable[[Any], Any]) -> tuple[Any, bool]:
        """Return (converted value or None, whether a present value was unusable).

        A mapped field reads only its mapped path; others try the common names.
        The mapping default applies when nothing usable was found.
        """
        mapped = self.mapping.fields.get(field) if self.mapping else None
        invalid = False
        for candidate in (mapped,) if mapped is not None else DEFAULT_ALIASES[field]:
            found = _resolve(self.data, candidate)
            if found is None or found[1] is None:
                continue
            result = convert(found[1])
            if result is None:
                invalid = True  # stays in attributes
                continue
            self.consumed.append(found[0])
            return result, invalid
        default = self.mapping.defaults.get(field) if self.mapping else None
        if default is not None:
            result = convert(redact_text(clean_text(default[:MAX_MESSAGE])))
            if result is not None:
                return result, invalid
        return None, invalid


class _Bounder:
    """Final size limits, applied to already redacted values."""

    def __init__(self) -> None:
        self.budget = MAX_ATTRIBUTES_BYTES
        self.truncated = False

    def text(self, value: str, limit: int) -> str:
        if len(value) > limit:
            self.truncated = True
            return value[:limit]
        return value

    def _spend(self, cost: int) -> bool:
        if cost > self.budget:
            self.truncated = True
            return False
        self.budget -= cost
        return True

    def value(self, value: Any) -> tuple[bool, Any]:
        """(kept, bounded value)."""
        if isinstance(value, dict):
            if not self._spend(2):
                return False, None
            result: dict[str, Any] = {}
            for key, item in value.items():
                name = self.text(key, MAX_KEY)
                suffix = 1
                while name in result:
                    suffix += 1
                    name = f"{key[: MAX_KEY - 8]}~{suffix}"
                if not self._spend(len(json.dumps(name, ensure_ascii=False).encode()) + 2):
                    continue
                kept, bounded = self.value(item)
                if kept:
                    result[name] = bounded
            return True, result
        if isinstance(value, list):
            if not self._spend(2):
                return False, None
            items: list[Any] = []
            for item in value:
                kept, bounded = self.value(item)
                if not kept:
                    break
                items.append(bounded)
            return True, items
        if isinstance(value, str):
            value = self.text(value, MAX_ATTRIBUTE_STRING)
        cost = len(json.dumps(value, ensure_ascii=False).encode()) + 1
        return (True, value) if self._spend(cost) else (False, None)


def _canonical_paths(mapping: FieldMapping | None) -> PathTree:
    """Every place a canonical field can be read from."""
    paths: list[str] = []
    for name, aliases in DEFAULT_ALIASES.items():
        mapped = mapping.fields.get(name) if mapping else None
        if mapped is None:
            paths.extend(aliases)
        elif len(mapped) <= MAX_PATH:
            paths.append(mapped)
    return path_tree(paths)


def _expiry(received_at: datetime, retention_days: int) -> datetime:
    days = max(1, min(retention_days, MAX_RETENTION_DAYS))
    try:
        return received_at + timedelta(days=days)
    except OverflowError:
        return datetime.max.replace(tzinfo=timezone.utc)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    try:
        return value.astimezone(timezone.utc)
    except OverflowError:
        return value


def normalize_event(
    envelope: EventEnvelope,
    event: EnvelopeEvent,
    mapping: FieldMapping | None,
    *,
    ingested_at: datetime,
) -> ProcessedEvent:
    """Deterministic: only ingested_at differs when an envelope is processed again."""
    received_at = _aware(envelope.received_at)
    clean, truncated = sanitize(event.data, _canonical_paths(mapping))
    keys = build_key_set(mapping.redact_fields if mapping else ())
    safe: dict[str, Any] = redact(clean, keys)

    keep_raw = mapping.keep_raw if mapping else True
    raw_event = json.dumps(safe, ensure_ascii=False, separators=(",", ":")) if keep_raw else ""

    attributes: dict[str, Any] = json.loads(json.dumps(safe))  # private deep copy
    if PLATFORM_KEY in attributes:
        attributes[f"{PLATFORM_KEY}_customer"] = attributes.pop(PLATFORM_KEY)

    extractor = _Extractor(attributes, mapping)
    timestamp, bad_timestamp = extractor.take(
        "timestamp", lambda value: parse_timestamp(value, received_at)
    )
    level_original, _ = extractor.take("level", _scalar_text)
    texts = {
        name: extractor.take(name, _scalar_text)[0] or ""
        for name in ("message", "service", "trace_id", "span_id", "request_id")
    }
    # The ingestion API assigned the identity from this value; do not store it twice.
    if attributes.get("event_id") == event.event_id:
        extractor.consumed.append(("event_id",))
    for path in extractor.consumed:
        _remove(attributes, path)
    collided = _merge_nested_attributes(attributes)

    bounder = _Bounder()
    message = bounder.text(texts["message"], MAX_MESSAGE)
    service = bounder.text(texts["service"], MAX_SERVICE)
    identifiers = {
        name: bounder.text(texts[name], MAX_IDENTIFIER)
        for name in ("trace_id", "span_id", "request_id")
    }
    level_original = bounder.text(level_original or "", MAX_LEVEL_ORIGINAL)
    raw_event = bounder.text(raw_event, MAX_RAW_EVENT)
    _, bounded_attributes = bounder.value(attributes)

    marks: dict[str, bool] = {}
    if timestamp is None and bad_timestamp:
        marks["timestamp_invalid"] = True
    if truncated or bounder.truncated:
        marks["truncated"] = True
    if collided:
        marks["attribute_collision"] = True
    if marks:
        bounded_attributes[PLATFORM_KEY] = marks

    return ProcessedEvent(
        tenant_id=envelope.tenant_id,
        project_id=envelope.project_id,
        event_id=event.event_id,
        batch_id=clean_text(envelope.batch_id[:MAX_IDENTIFIER]),
        environment=envelope.environment,
        timestamp=timestamp or received_at,
        received_at=received_at,
        ingested_at=ingested_at,
        expires_at=_expiry(received_at, envelope.retention_days),
        level=map_severity(level_original),
        level_original=level_original,
        service=service,
        message=message,
        attributes=bounded_attributes,
        raw_event=raw_event,
        **identifiers,
    )


def normalize_envelope(
    envelope: EventEnvelope, mapping: FieldMapping | None, *, ingested_at: datetime
) -> list[ProcessedEvent]:
    return [
        normalize_event(envelope, event, mapping, ingested_at=ingested_at)
        for event in envelope.events
    ]
