"""The structured query model. Stores compile it; customers never send SQL."""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from logsphere.contracts.models import Frozen, ProcessedEvent

TOP_LEVEL_FIELDS = frozenset(
    {"level", "service", "environment", "message", "trace_id", "span_id", "request_id", "event_id"}
)
ATTRIBUTE_PREFIX = "attributes."
# Each segment is restricted so a path is always safe to place in a JSON path.
ATTRIBUTE_PATH_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}$")
MAX_FILTERS = 20
MAX_IN_VALUES = 100
MAX_VALUE_LENGTH = 1024
MAX_PAGE_SIZE = 1000

Scalar = str | int | float | bool


class Operator(StrEnum):
    EQ = "equals"
    NE = "not_equals"
    CONTAINS = "contains"
    IN = "in"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    EXISTS = "exists"


RANGE_OPERATORS = frozenset({Operator.GT, Operator.GTE, Operator.LT, Operator.LTE})


class SortOrder(StrEnum):
    DESC = "timestamp_desc"
    ASC = "timestamp_asc"


def is_allowed_field(name: str) -> bool:
    if name in TOP_LEVEL_FIELDS:
        return True
    if name.startswith(ATTRIBUTE_PREFIX):
        return bool(ATTRIBUTE_PATH_RE.fullmatch(name[len(ATTRIBUTE_PREFIX) :]))
    return False


class Filter(Frozen):
    """Semantics every store must implement identically.

    - A missing attribute matches nothing, including not_equals.
    - contains is a case-insensitive literal substring match on strings.
    - equals and in are type strict: the number 1 does not equal the string "1".
    - Range operators on attributes match numbers only.
    - exists takes no value.
    """

    field: str
    operator: Operator
    value: Scalar | tuple[Scalar, ...] | None = None

    @field_validator("field")
    @classmethod
    def _field_allowed(cls, value: str) -> str:
        if not is_allowed_field(value):
            raise ValueError("unsupported field")
        return value

    @model_validator(mode="after")
    def _value_shape(self) -> Filter:
        op, value = self.operator, self.value
        if op is Operator.EXISTS:
            if value is not None:
                raise ValueError("exists takes no value")
            return self
        if op is Operator.IN:
            if not isinstance(value, tuple) or not 1 <= len(value) <= MAX_IN_VALUES:
                raise ValueError("in needs a non-empty list of bounded size")
            values: tuple[Any, ...] = value
        else:
            if value is None or isinstance(value, tuple):
                raise ValueError("operator needs a single value")
            values = (value,)
        for item in values:
            if isinstance(item, str) and (len(item) > MAX_VALUE_LENGTH or "\x00" in item):
                raise ValueError("value too long or contains a null byte")
        if op is Operator.CONTAINS and not isinstance(value, str):
            raise ValueError("contains needs a string")
        if self.field in TOP_LEVEL_FIELDS:
            if any(not isinstance(item, str) for item in values):
                raise ValueError("this field compares against strings")
            if op in RANGE_OPERATORS:
                raise ValueError("range operators apply to numeric attributes only")
        elif op in RANGE_OPERATORS and (isinstance(value, bool) or not isinstance(value, (int, float))):
            raise ValueError("range operators need a number")
        return self


class Cursor(Frozen):
    """Keyset position: the last row already returned."""

    timestamp: datetime
    event_id: str


class LogQuery(Frozen):
    """A fully authorized query. tenant_id and project_id come from AccessContext."""

    tenant_id: UUID
    project_id: UUID
    start: datetime
    end: datetime
    filters: tuple[Filter, ...] = Field(default=(), max_length=MAX_FILTERS)
    search_text: str | None = Field(default=None, max_length=MAX_VALUE_LENGTH)
    sort: SortOrder = SortOrder.DESC
    limit: int = Field(default=100, ge=1, le=MAX_PAGE_SIZE)
    cursor: Cursor | None = None
    timeout_seconds: float = Field(default=10.0, gt=0, le=60)

    @model_validator(mode="after")
    def _range(self) -> LogQuery:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("timestamps must be timezone aware")
        if self.start >= self.end:
            raise ValueError("start must be before end")
        return self


class SearchPage(Frozen):
    """start is inclusive, end is exclusive. Ordering is (timestamp, event_id)."""

    events: tuple[ProcessedEvent, ...]
    has_more: bool


class FieldInfo(Frozen):
    name: str
    types: tuple[str, ...]
    count: int


class AggregateBucket(Frozen):
    bucket_start: datetime
    group: str | None
    count: int


AGGREGATE_GROUP_FIELDS = frozenset({"level", "service", "environment"})
MAX_AGGREGATE_BUCKETS = 2000
