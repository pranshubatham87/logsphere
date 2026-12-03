"""Strict parsing and validation of ingestion requests.

Error messages and reasons are fixed strings: they never repeat customer data.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, NoReturn

from logsphere.contracts.errors import BadRequest, PayloadTooLarge, Unprocessable
from logsphere.contracts.models import ENVIRONMENT_PATTERN, EVENT_ID_PATTERN

MAX_ERROR_DETAILS = 100
_MIN_INTEGER = -(2**63)
_MAX_INTEGER = 2**64 - 1
_TOP_LEVEL_KEYS = frozenset({"environment", "project", "events"})
_ENVIRONMENT = re.compile(ENVIRONMENT_PATTERN)
_EVENT_ID = re.compile(EVENT_ID_PATTERN)
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
# A string (possibly unterminated, so the scan never backtracks) or a bracket.
_STRUCTURE = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*"?|[\[\]{}]', re.DOTALL)


def is_environment(value: str) -> bool:
    return _ENVIRONMENT.fullmatch(value) is not None


def is_event_id(value: str) -> bool:
    return _EVENT_ID.fullmatch(value) is not None


def _check_nesting(body: bytes, limit: int) -> None:
    """Refuse deep nesting before the recursive JSON parser sees it."""
    depth = 0
    for match in _STRUCTURE.finditer(body):
        token = match.group()
        if token in (b"{", b"["):
            depth += 1
            if depth > limit:
                raise BadRequest("JSON is nested too deeply")
        elif token in (b"}", b"]"):
            depth -= 1


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise BadRequest("JSON objects must not repeat a key")
    return result


def _no_constants(_name: str) -> NoReturn:
    raise BadRequest("NaN and Infinity are not valid JSON")


def parse_body(body: bytes, *, max_event_depth: int) -> dict[str, Any]:
    # The request object and the events array wrap each event. The slack lets an
    # event that is somewhat too deep be reported by index instead.
    _check_nesting(body, 2 * max_event_depth + 8)
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise BadRequest("Request body must be UTF-8") from None
    try:
        payload = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_constants)
    except (ValueError, RecursionError):
        raise BadRequest("Request body is not valid JSON") from None
    if not isinstance(payload, dict):
        raise BadRequest("Request body must be a JSON object")
    return payload


def check_structure(payload: dict[str, Any], *, max_events: int) -> tuple[str, str | None, list]:
    """Return (environment, project, events)."""
    if not payload.keys() <= _TOP_LEVEL_KEYS:
        raise BadRequest("Only environment, project and events are allowed")
    environment = payload.get("environment")
    if not isinstance(environment, str) or not is_environment(environment):
        raise BadRequest("environment is required: 1 to 64 letters, digits, '.', '_' or '-'")
    project = payload.get("project")
    if project is not None and not isinstance(project, str):
        raise BadRequest("project must be a string")
    events = payload.get("events")
    if not isinstance(events, list) or not events:
        raise BadRequest("events must be a non-empty array")
    if len(events) > max_events:
        raise PayloadTooLarge(f"A batch may contain at most {max_events} events")
    return environment, project, events


def _encodable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate
        return False
    return True


def _event_problem(
    event: Any, *, max_bytes: int, max_depth: int, max_key_length: int, max_fields: int
) -> str | None:
    if not isinstance(event, dict):
        return "event_not_an_object"
    fields = 0
    stack: list[tuple[Any, int]] = [(event, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, (dict, list)):
            if depth > max_depth:
                return "too_deeply_nested"
            if isinstance(value, dict):
                fields += len(value)
                if fields > max_fields:
                    return "too_many_fields"
                for key in value:
                    if not key:
                        return "empty_key"
                    if len(key) > max_key_length:
                        return "key_too_long"
                    if _CONTROL_CHARACTERS.search(key):
                        return "control_character_in_key"
                    if not _encodable(key):
                        return "invalid_unicode"
                value = value.values()
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if "\x00" in value:
                return "null_byte"
            if not _encodable(value):
                return "invalid_unicode"
        elif isinstance(value, float):
            if not math.isfinite(value):
                return "number_out_of_range"
        elif isinstance(value, int) and not _MIN_INTEGER <= value <= _MAX_INTEGER:
            return "number_out_of_range"
    if "event_id" in event:
        event_id = event["event_id"]
        if not isinstance(event_id, str) or not is_event_id(event_id):
            return "invalid_event_id"
    size = len(json.dumps(event, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if size > max_bytes:
        return "event_too_large"
    return None


event_problem = _event_problem  # shared with the OTLP path: one definition of "acceptable"


def check_events(
    events: list, *, max_bytes: int, max_depth: int, max_key_length: int, max_fields: int
) -> None:
    """All or nothing: raises Unprocessable if any event is invalid."""
    problems: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, event in enumerate(events):
        reason = _event_problem(
            event,
            max_bytes=max_bytes,
            max_depth=max_depth,
            max_key_length=max_key_length,
            max_fields=max_fields,
        )
        if reason is None and "event_id" in event:
            # Storage keeps one row per id, so accepting both would lose one.
            if event["event_id"] in seen:
                reason = "duplicate_event_id"
            seen.add(event["event_id"])
        if reason is not None:
            problems.append({"index": index, "reason": reason})
            if len(problems) >= MAX_ERROR_DETAILS:
                break
    if problems:
        raise Unprocessable("The batch contains invalid events", details=problems)
