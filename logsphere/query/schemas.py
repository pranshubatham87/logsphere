"""Request bodies. Unknown fields are rejected; tenant ids are never accepted."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from pydantic import Field, StrictInt, field_validator

from logsphere.contracts.models import Frozen
from logsphere.contracts.query import (
    AGGREGATE_GROUP_FIELDS,
    MAX_FILTERS,
    MAX_PAGE_SIZE,
    MAX_VALUE_LENGTH,
    Filter,
    SortOrder,
)

DEFAULT_PAGE_SIZE = 100
DEFAULT_FIELD_LIMIT = 200
MAX_FIELD_LIMIT = 1000
MAX_CURSOR_LENGTH = 1024
MAX_INTERVAL_SECONDS = 366 * 86_400
_INT_MIN, _INT_MAX = -(2**63), 2**63 - 1


def _check_scalar(value: Any) -> None:
    """Refuse values that no store can compare or that cannot be encoded."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("text is not valid unicode") from None
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("number must be finite")
    elif isinstance(value, int) and not _INT_MIN <= value <= _INT_MAX:
        raise ValueError("integer out of range")


class TimeRange(Frozen):
    """from is inclusive, to is exclusive. Both are ISO 8601 with a timezone."""

    start: datetime = Field(alias="from")
    end: datetime = Field(alias="to")

    @field_validator("start", "end", mode="before")
    @classmethod
    def _text_only(cls, value: Any) -> Any:
        if not isinstance(value, str):
            raise ValueError("timestamp must be an ISO 8601 string")
        return value

    @field_validator("start", "end")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamp needs a timezone")
        try:
            return value.astimezone(timezone.utc)
        except (OverflowError, ValueError):
            raise ValueError("timestamp out of range") from None

    @field_validator("end")
    @classmethod
    def _ordered(cls, value: datetime, info: Any) -> datetime:
        start = info.data.get("start")
        if start is not None and value <= start:
            raise ValueError("to must be after from")
        return value


class _Scoped(Frozen):
    project_id: UUID
    time_range: TimeRange


class _Filtered(_Scoped):
    filters: tuple[Filter, ...] = Field(default=(), max_length=MAX_FILTERS)
    search_text: str | None = Field(default=None, max_length=MAX_VALUE_LENGTH)

    @field_validator("filters")
    @classmethod
    def _comparable(cls, filters: tuple[Filter, ...]) -> tuple[Filter, ...]:
        for item in filters:
            values = item.value if isinstance(item.value, tuple) else (item.value,)
            for value in values:
                _check_scalar(value)
        return filters

    @field_validator("search_text")
    @classmethod
    def _clean_text(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if "\x00" in value:
            raise ValueError("text contains a null byte")
        _check_scalar(value)
        return value


class SearchRequest(_Filtered):
    sort: SortOrder = SortOrder.DESC
    limit: StrictInt = Field(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE)
    cursor: str | None = Field(default=None, max_length=MAX_CURSOR_LENGTH)


class FieldsRequest(_Scoped):
    limit: StrictInt = Field(default=DEFAULT_FIELD_LIMIT, ge=1, le=MAX_FIELD_LIMIT)


class AggregateRequest(_Filtered):
    interval_seconds: StrictInt = Field(ge=1, le=MAX_INTERVAL_SECONDS)
    group_by: str | None = None

    @field_validator("group_by")
    @classmethod
    def _groupable(cls, value: str | None) -> str | None:
        if value is not None and value not in AGGREGATE_GROUP_FIELDS:
            raise ValueError("unsupported group_by field")
        return value
