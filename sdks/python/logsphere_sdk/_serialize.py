"""Turn arbitrary application values into events the ingestion API accepts.

The server validates a batch all-or-nothing, so one unacceptable event would
cost every event sent with it. Its rules (object keys, field count, depth, text,
numbers) are therefore enforced here, on each event, before it is queued.
"""

from __future__ import annotations

import dataclasses
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence, Set
from datetime import date, datetime, time
from enum import Enum
from typing import Any

# The event object is depth 1. Kept below the server limit (16), which also
# counts the request wrapper around each event.
MAX_DEPTH = 12
MAX_NODES = 5_000
# Server limits on object keys, and on keys counted over all objects of one event.
MAX_KEY_LENGTH = 256
MAX_FIELDS = 1_000
# Fields the SDK itself may add: event_id, timestamp, service, original_event_id
# and logsphere_truncated.
RESERVED_FIELDS = 8
TRUNCATED = "[TRUNCATED]"
CIRCULAR = "[CIRCULAR]"

# Identity and routing fields: large values listed earlier must not crowd them out.
PRIORITY_KEYS = (
    "event_id",
    "timestamp",
    "level",
    "message",
    "service",
    "trace_id",
    "span_id",
    "request_id",
)

EVENT_ID_RE = re.compile(r"[A-Za-z0-9._:-]{1,128}")

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_INT_MIN, _INT_MAX = -(2**63), 2**63 - 1


def clean_text(value: str, max_length: int) -> str:
    # str.__str__ gives a plain copy even for str subclasses with their own methods.
    text = str.__str__(value)
    if len(text) > max_length:
        text = text[:max_length] + TRUNCATED
    # The server refuses null characters, and lone surrogates are not valid UTF-8.
    return text.replace("\x00", "\ufffd").encode("utf-8", "replace").decode("utf-8")


def _fit(name: str, suffix: str) -> str:
    """name followed by suffix, cut so that the result is a legal key length."""
    return name[: MAX_KEY_LENGTH - len(suffix)] + suffix


def clean_key(key: str) -> str:
    """A key that is not empty, not too long and has no control characters."""
    text = str.__str__(key)
    too_long = len(text) > MAX_KEY_LENGTH
    text = _CONTROL_CHARACTERS.sub("_", text[:MAX_KEY_LENGTH])
    text = text.encode("utf-8", "replace").decode("utf-8")
    if too_long:
        return _fit(text, TRUNCATED)
    return text or "_empty"


def _describe(value: Any, max_length: int) -> str:
    try:
        return clean_text(str(value), max_length)
    except Exception:
        return f"<unserializable {type(value).__name__}>"


class _Converter:
    def __init__(self, max_string: int) -> None:
        self.max_string = max_string
        self.fields = MAX_FIELDS - RESERVED_FIELDS
        self.truncated = False  # object members were left out
        self.active: set[int] = set()
        self.refill()

    def refill(self) -> None:
        """Reset the work budgets. The field budget is for the whole event."""
        self.nodes = MAX_NODES
        self.characters = self.max_string * 2

    def text(self, value: str) -> str:
        if self.characters <= 0:
            return TRUNCATED
        result = clean_text(value, min(self.max_string, self.characters))
        self.characters -= len(result)
        return result

    def convert(self, value: Any, depth: int) -> Any:
        self.nodes -= 1
        if self.nodes < 0:
            return TRUNCATED
        try:
            return self._convert(value, depth)
        except Exception:
            return f"<unserializable {type(value).__name__}>"

    def _convert(self, value: Any, depth: int) -> Any:
        if value is None or value is True or value is False:
            return value
        if isinstance(value, Enum):
            return self.convert(value.value, depth)
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, int):
            number = int.__int__(value)
            if _INT_MIN <= number <= _INT_MAX:
                return number
            # Very large integers cannot even be formatted cheaply.
            if number.bit_length() > 4096:
                return "<huge integer>"
            return str(number)
        if isinstance(value, float):
            real = float.__float__(value)
            return real if math.isfinite(real) else repr(real)
        if isinstance(value, (datetime, date, time)):
            return self.text(value.isoformat())
        if isinstance(value, (bytes, bytearray, memoryview)):
            return self.text(bytes(value[: self.max_string]).decode("utf-8", "replace"))
        if isinstance(value, BaseException):
            return self.text(f"{type(value).__name__}: {_describe(value, self.max_string)}")
        is_record = dataclasses.is_dataclass(value) and not isinstance(value, type)
        if is_record or isinstance(value, (Mapping, Sequence, Set)):
            if depth > MAX_DEPTH:
                return TRUNCATED
            if id(value) in self.active:
                return CIRCULAR
            self.active.add(id(value))
            try:
                if is_record:
                    value = {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
                if isinstance(value, Mapping):
                    return self._object(value, depth)
                return self._array(value, depth)
            finally:
                self.active.discard(id(value))
        return self.text(_describe(value, self.max_string))

    def _object(self, value: Mapping, depth: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        self.add_members(result, value.items(), depth)
        return result

    def add_members(
        self, result: dict[str, Any], members: Iterable[tuple[Any, Any]], depth: int
    ) -> None:
        repeats: dict[str, int] = {}
        for key, item in members:
            if self.nodes <= 0 or self.fields <= 0:
                self.truncated = True
                break
            self.fields -= 1
            name = clean_key(key if isinstance(key, str) else _describe(key, MAX_KEY_LENGTH + 1))
            if name in result:  # two keys became the same: keep both values
                base, number = name, repeats.get(name, 1)
                while name in result:
                    number += 1
                    name = _fit(base, f"~{number}")
                repeats[base] = number
            result[name] = self.convert(item, depth + 1)

    def _array(self, value: Any, depth: int) -> list[Any]:
        result: list[Any] = []
        for item in value:
            if self.nodes <= 0:
                result.append(TRUNCATED)
                break
            result.append(self.convert(item, depth + 1))
        return result


def to_json_object(event: Mapping[str, Any], max_string: int) -> dict[str, Any]:
    """A deep, bounded copy of the event that satisfies the server's content rules."""
    converter = _Converter(max_string)
    converter.active.add(id(event))
    first = [name for name in PRIORITY_KEYS if name in event]
    converter.fields -= len(first)
    result: dict[str, Any] = {}
    for name in first:
        converter.refill()
        result[name] = converter.convert(event[name], 2)
    converter.refill()
    others = (
        (key, item) for key, item in event.items() if not (isinstance(key, str) and key in first)
    )
    converter.add_members(result, others, 1)
    if converter.truncated:
        result["logsphere_truncated"] = True
    return result


def encode(value: Any) -> bytes:
    # ASCII output is the longest compact spelling, so size checks are conservative.
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode(
        "ascii"
    )
