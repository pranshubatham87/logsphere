"""LogStore on ClickHouse through clickhouse-connect.

Verified against a single-node ClickHouse 25.8.9: the conformance suite and
tests/integration/test_clickhouse_real.py. NOT verified on a replicated cluster or with TLS.

Duplicate handling, three layers:
1. write_batch looks up which event ids of the batch are already visible and does
   not insert them again, whatever their timestamp.
2. ReplacingMergeTree ordered by (tenant, project, timestamp, event_id) collapses
   rows with the same key. Reprocessing one envelope always yields the same key,
   so redelivery and unknown-outcome retries converge. Every read uses FINAL.
3. search and get_event also apply LIMIT 1 BY event_id.

Limit: layer 1 is check-then-insert. If two writers concurrently insert the same
event id with DIFFERENT timestamps, both rows remain; search pages each show the
id at most once, but it can appear on two pages and be counted twice by
aggregate and fields. The processing pipeline gives each project one broker
partition and therefore one writer, so this needs a stale consumer racing a new
one on two different envelopes that reuse an event id. On a replicated cluster
layer 1 additionally needs reads that see prior inserts (quorum inserts and
select_sequential_consistency); this adapter does not configure that.

Durability: inserts are synchronous (no async_insert) and the table fsyncs new
parts, so a returned insert is on disk on one node. Replication is not set up.
"""

from __future__ import annotations

import asyncio
import math
import re
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, TypeVar
from urllib.parse import urlsplit
from uuid import UUID

from logsphere.contracts.errors import (
    BadRequest,
    LogSphereError,
    PermanentStorageError,
    QueryTimeout,
    StorageUnavailable,
)
from logsphere.contracts.models import ProcessedEvent
from logsphere.contracts.query import (
    ATTRIBUTE_PREFIX,
    TOP_LEVEL_FIELDS,
    AggregateBucket,
    FieldInfo,
    Filter,
    LogQuery,
    Operator,
    SearchPage,
    SortOrder,
)
from logsphere.storage import common

T = TypeVar("T")

# TTL and expires_at are kept inside the range of 32 bit DateTime.
_MAX_EXPIRY_US = common.query_micros(datetime(2105, 12, 31, tzinfo=timezone.utc))
# Range of DateTime64(6).
_MIN_TIME_US = common.query_micros(datetime(1900, 1, 1, tzinfo=timezone.utc))
_MAX_TIME_US = common.query_micros(datetime(2262, 1, 1, tzinfo=timezone.utc))
_ID_CHUNK = 1000

DDL = """
CREATE TABLE IF NOT EXISTS {table}
(
    tenant_id UUID,
    project_id UUID,
    event_id String,
    batch_id String,
    environment LowCardinality(String),
    timestamp DateTime64(6, 'UTC'),
    received_at DateTime64(6, 'UTC'),
    ingested_at DateTime64(6, 'UTC'),
    expires_at DateTime64(6, 'UTC'),
    level LowCardinality(String),
    level_original String,
    service String,
    message String,
    trace_id String,
    span_id String,
    request_id String,
    raw_event String,
    attributes String,
    field_names Array(String),
    field_types Array(String),
    INDEX idx_event_id event_id TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_trace_id trace_id TYPE bloom_filter(0.01) GRANULARITY 1,
    INDEX idx_service service TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_level level TYPE set(16) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(expires_at)
PARTITION BY toYYYYMM(timestamp)
ORDER BY (tenant_id, project_id, timestamp, event_id)
TTL toDateTime(expires_at) DELETE
SETTINGS index_granularity = 8192, fsync_after_insert = 1, fsync_part_directory = 1
"""

COLUMNS = (
    "tenant_id", "project_id", "event_id", "batch_id", "environment", "timestamp",
    "received_at", "ingested_at", "expires_at", "level", "level_original", "service", "message",
    "trace_id", "span_id", "request_id", "raw_event", "attributes", "field_names", "field_types",
)
_TIME_COLUMNS = ("timestamp", "received_at", "ingested_at", "expires_at")
_TYPE_OVERRIDES = {
    "tenant_id": "UUID",
    "project_id": "UUID",
    "environment": "LowCardinality(String)",
    "level": "LowCardinality(String)",
    "field_names": "Array(String)",
    "field_types": "Array(String)",
    **{name: "DateTime64(6, 'UTC')" for name in _TIME_COLUMNS},
}
COLUMN_TYPES = tuple(_TYPE_OVERRIDES.get(name, "String") for name in COLUMNS)

# Times are read as integers so no driver timezone handling can alter them.
# Aliases differ from column names so WHERE and ORDER BY keep using the columns.
_SELECT = ", ".join(
    f"toUnixTimestamp64Micro({name}) AS {name}_us" if name in _TIME_COLUMNS else name
    for name in COLUMNS[:-2]
)

INSERT_SETTINGS = {"async_insert": 0, "wait_end_of_query": 1}

_TIMEOUT_CODES = {159, 160}  # TIMEOUT_EXCEEDED, TOO_SLOW
_LIMIT_CODES = {158, 307, 396}  # TOO_MANY_ROWS, TOO_MANY_BYTES, TOO_MANY_ROWS_OR_BYTES
# Codes that mean "this data can never be inserted". Anything else is retried:
# wrongly retrying delays data, wrongly rejecting quarantines good data.
_BAD_DATA_CODES = {6, 26, 27, 38, 41, 53, 69, 70, 72, 117, 128, 131, 321, 469}

_RANGE_SQL = {Operator.GT: ">", Operator.GTE: ">=", Operator.LT: "<", Operator.LTE: "<="}
_NUMERIC_TYPES = "('Int64', 'UInt64', 'Double')"
_TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}(\.[A-Za-z_][A-Za-z0-9_]{0,63})?$")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class _Params:
    """Collects server side bind parameters. Values never enter the SQL text."""

    def __init__(self, initial: dict[str, Any] | None = None) -> None:
        self.values: dict[str, Any] = dict(initial or {})
        self._count = 0

    def add(self, value: Any, kind: str) -> str:
        name = f"p{self._count}"
        self._count += 1
        self.values[name] = value
        return f"{{{name}:{kind}}}"


def _fits_int64(value: int | float) -> bool:
    return common.INT64_MIN <= value <= common.INT64_MAX


def _as_float(value: int | float) -> float:
    try:
        return float(value)
    except OverflowError:
        return math.inf if value > 0 else -math.inf


class _Attribute:
    def __init__(self, field: str, params: _Params) -> None:
        keys = field[len(ATTRIBUTE_PREFIX) :].split(".")
        self.args = ", ".join(["attributes", *(params.add(key, "String") for key in keys)])
        self.params = params

    @property
    def present(self) -> str:
        return f"JSONHas({self.args})"

    @property
    def type(self) -> str:
        return f"toString(JSONType({self.args}))"

    def _numeric(self, operator: str, value: int | float) -> str:
        """Compare in the stored number's own type to keep 64 bit integers exact."""
        if isinstance(value, float) and value.is_integer() and _fits_int64(value):
            value = int(value)
        exact = isinstance(value, int) and _fits_int64(value)
        real = self.params.add(_as_float(value), "Float64")
        integer = self.params.add(value, "Int64") if exact else real
        return (
            f"(({self.type} = 'Int64' AND JSONExtractInt({self.args}) {operator} {integer}) OR "
            f"({self.type} = 'UInt64' AND JSONExtractUInt({self.args}) {operator} {integer}) OR "
            f"({self.type} = 'Double' AND JSONExtractFloat({self.args}) {operator} {real}))"
        )

    def equals_any(self, values: Sequence[Any]) -> str:
        clauses: list[str] = []
        texts = [v for v in values if isinstance(v, str)]
        if texts:
            array = self.params.add(texts, "Array(String)")
            clauses.append(f"({self.type} = 'String' AND JSONExtractString({self.args}) IN {array})")
        for flag in sorted({v for v in values if isinstance(v, bool)}):
            wanted = self.params.add(int(flag), "UInt8")
            clauses.append(f"({self.type} = 'Bool' AND JSONExtractBool({self.args}) = {wanted})")
        for value in values:
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value == value:
                clauses.append(self._numeric("=", value))
        return f"({' OR '.join(clauses)})" if clauses else "0"

    def compare(self, operator: str, value: int | float) -> str:
        if value != value:
            return "0"
        return f"({self.type} IN {_NUMERIC_TYPES} AND {self._numeric(operator, value)})"


def _compile_filter(item: Filter, params: _Params) -> str:
    op, value = item.operator, item.value
    if item.field in TOP_LEVEL_FIELDS:
        column = item.field  # from a fixed allowlist
        if op is Operator.EXISTS:
            return f"{column} != ''"
        if op is Operator.EQ:
            return f"{column} = {params.add(value, 'String')}"
        if op is Operator.NE:
            return f"{column} != {params.add(value, 'String')}"
        if op is Operator.IN:
            assert isinstance(value, tuple)
            return f"{column} IN {params.add(list(value), 'Array(String)')}"
        if op is Operator.CONTAINS:
            return f"positionCaseInsensitiveUTF8({column}, {params.add(value, 'String')}) > 0"
        raise PermanentStorageError("unsupported filter")

    attribute = _Attribute(item.field, params)
    if op is Operator.EXISTS:
        return attribute.present
    if op is Operator.EQ:
        return attribute.equals_any((value,))
    if op is Operator.IN:
        assert isinstance(value, tuple)
        return attribute.equals_any(value)
    if op is Operator.NE:
        return f"({attribute.present} AND NOT {attribute.equals_any((value,))})"
    if op is Operator.CONTAINS:
        needle = params.add(value, "String")
        return (
            f"({attribute.type} = 'String' AND "
            f"positionCaseInsensitiveUTF8(JSONExtractString({attribute.args}), {needle}) > 0)"
        )
    assert isinstance(value, (int, float))
    return attribute.compare(_RANGE_SQL[op], value)


_SCOPE = "tenant_id = {tenant_id:UUID} AND project_id = {project_id:UUID}"
_VISIBLE = "expires_at > fromUnixTimestamp64Micro({now_us:Int64}, 'UTC')"
_RANGE = (
    "timestamp >= fromUnixTimestamp64Micro({start_us:Int64}, 'UTC') AND "
    "timestamp < fromUnixTimestamp64Micro({end_us:Int64}, 'UTC')"
)


def _scope_params(tenant_id: UUID, project_id: UUID) -> dict[str, Any]:
    return {"tenant_id": str(tenant_id), "project_id": str(project_id)}


def compile_where(query: LogQuery, now_us: int) -> tuple[str, _Params]:
    params = _Params(
        {
            **_scope_params(query.tenant_id, query.project_id),
            "start_us": common.query_micros(query.start),
            "end_us": common.query_micros(query.end),
            "now_us": now_us,
        }
    )
    clauses = [_SCOPE, _RANGE, _VISIBLE]
    clauses += [_compile_filter(item, params) for item in query.filters]
    if query.search_text:
        needle = params.add(query.search_text, "String")
        clauses.append(f"positionCaseInsensitiveUTF8(message, {needle}) > 0")
    return " AND ".join(clauses), params


def compile_search(table: str, query: LogQuery, now_us: int) -> tuple[str, dict[str, Any]]:
    where, params = compile_where(query, now_us)
    direction, comparison = ("DESC", "<") if query.sort is SortOrder.DESC else ("ASC", ">")
    if query.cursor is not None:
        at = params.add(common.query_micros(query.cursor.timestamp), "Int64")
        event_id = params.add(query.cursor.event_id, "String")
        where += (
            f" AND (timestamp, event_id) {comparison} "
            f"(fromUnixTimestamp64Micro({at}, 'UTC'), {event_id})"
        )
    limit = params.add(query.limit + 1, "UInt32")
    sql = (
        f"SELECT {_SELECT} FROM {table} FINAL WHERE {where} "
        f"ORDER BY timestamp {direction}, event_id {direction} "
        f"LIMIT 1 BY event_id LIMIT {limit}"
    )
    return sql, params.values


def _to_row(event: ProcessedEvent) -> list[Any]:
    times = [
        common.to_micros(value)
        for value in (event.timestamp, event.received_at, event.ingested_at, event.expires_at)
    ]
    if any(not _MIN_TIME_US <= value < _MAX_TIME_US for value in times[:3]):
        raise PermanentStorageError("timestamp is outside the supported range")
    times[3] = max(0, min(times[3], _MAX_EXPIRY_US))
    attributes = common.dump_attributes(event.attributes)
    fields = common.attribute_fields(event.attributes)
    texts = [
        event.event_id, event.batch_id, event.environment, event.level.value, event.level_original,
        event.service, event.message, event.trace_id, event.span_id, event.request_id,
        event.raw_event,
    ]
    try:
        for text in texts:
            text.encode("utf-8")
    except UnicodeError:
        raise PermanentStorageError("text cannot be encoded") from None
    return [
        event.tenant_id,
        event.project_id,
        texts[0],
        texts[1],
        texts[2],
        *times,
        *texts[3:],
        attributes,
        [name for name, _ in fields],
        [kind for _, kind in fields],
    ]


def _event(row: Sequence[Any]) -> ProcessedEvent:
    # _SELECT ends with raw_event, attributes.
    return common.event_from_row(row[:-1], row[-1])


def classify(error: Exception, *, writing: bool) -> Exception:
    """Turn a driver failure into a contract error. Server text is dropped: it can quote data."""
    if isinstance(error, (LogSphereError, PermanentStorageError)):
        return error
    code = getattr(error, "code", None)
    if not isinstance(code, int):
        code = None
    if writing:
        driver_data_error = code is None and type(error).__name__ == "DataError"
        if code in _BAD_DATA_CODES or driver_data_error:
            return PermanentStorageError(f"ClickHouse rejected the data (code {code})")
    else:
        if code in _TIMEOUT_CODES:
            return QueryTimeout("The query exceeded its time limit")
        if code in _LIMIT_CODES:
            return BadRequest(
                "The query is too expensive; narrow the time range", code="QUERY_TOO_EXPENSIVE"
            )
    return StorageUnavailable("Log storage is unavailable")


class ClickHouseLogStore:
    def __init__(
        self,
        url: str = "",
        *,
        client: Any = None,
        table: str = "logs",
        auto_create_schema: bool = True,
        clock: Callable[[], datetime] = _utc_now,
        threads: int = 8,
        max_pending: int = 64,
        connect_timeout_seconds: float = 5.0,
        request_timeout_seconds: float = 60.0,
        default_timeout_seconds: float = 10.0,
        max_rows_to_read: int = 100_000_000,
        max_memory_bytes: int = 2_000_000_000,
        max_result_rows: int = 10_000,
    ) -> None:
        if not url and client is None:
            raise ValueError("a ClickHouse url or client is required")
        if not _TABLE_RE.fullmatch(table):
            raise ValueError("invalid table name")
        self.table = table
        self._url = url
        self._client = client
        self._owns_client = client is None
        self._auto_create = auto_create_schema
        self._schema_ready = False
        self._clock = clock
        self._connect_timeout = connect_timeout_seconds
        self._request_timeout = request_timeout_seconds
        self._default_timeout = default_timeout_seconds
        self._max_rows_to_read = max_rows_to_read
        self._max_memory = max_memory_bytes
        self._max_result_rows = max_result_rows
        self._max_pending = max_pending
        self._pending = 0
        self._closed = False
        self._lock = threading.Lock()
        self._init_lock = threading.Lock()
        self._executor = ThreadPoolExecutor(threads, thread_name_prefix="ls-clickhouse")

    # -- execution -------------------------------------------------------------------

    def _connect(self) -> Any:
        import clickhouse_connect

        scheme = urlsplit(self._url).scheme
        options: dict[str, Any] = {}
        if scheme in ("http", "https"):
            options["interface"] = scheme
        return clickhouse_connect.get_client(
            dsn=self._url,
            connect_timeout=self._connect_timeout,
            send_receive_timeout=self._request_timeout,
            # A session would forbid concurrent queries on the shared client.
            autogenerate_session_id=False,
            **options,
        )

    def _ready_client(self, *, schema: bool = True) -> Any:
        if self._client is not None and (self._schema_ready or not (schema and self._auto_create)):
            return self._client
        with self._init_lock:
            if self._client is None:
                self._client = self._connect()
            if schema and self._auto_create and not self._schema_ready:
                self._client.command(DDL.format(table=self.table))
                self._schema_ready = True
        return self._client

    async def _call(self, work: Callable[[], T], *, writing: bool, timeout: float) -> T:
        with self._lock:
            if self._closed:
                raise StorageUnavailable("The log store is closed")
            if self._pending >= self._max_pending:
                raise StorageUnavailable("The log store is busy")
            self._pending += 1

        def run() -> T:
            try:
                return work()
            except Exception as exc:
                raise classify(exc, writing=writing) from None

        def done(_future: Any) -> None:
            with self._lock:
                self._pending -= 1

        future = self._executor.submit(run)
        future.add_done_callback(done)
        try:
            async with asyncio.timeout(timeout):
                return await asyncio.wrap_future(future)
        except TimeoutError:
            if writing:
                # Unknown outcome. Retrying is safe because writes are idempotent.
                raise StorageUnavailable("Log storage did not answer in time") from None
            raise QueryTimeout("The query exceeded its time limit") from None

    def _read_settings(self, timeout: float) -> dict[str, Any]:
        return {
            "max_execution_time": max(1, math.ceil(timeout)),
            "timeout_overflow_mode": "throw",
            "max_rows_to_read": self._max_rows_to_read,
            "read_overflow_mode": "throw",
            "max_result_rows": self._max_result_rows,
            "result_overflow_mode": "throw",
            "max_memory_usage": self._max_memory,
            # Partitions derive from the sort key, so FINAL may treat them separately.
            "do_not_merge_across_partitions_select_final": 1,
            "wait_end_of_query": 1,
        }

    def _rows(self, sql: str, params: dict[str, Any], timeout: float) -> list[Sequence[Any]]:
        result = self._ready_client().query(
            sql, parameters=params, settings=self._read_settings(timeout)
        )
        return list(result.result_rows)

    def _now_us(self) -> int:
        return common.query_micros(self._clock())

    async def create_schema(self) -> None:
        def work() -> None:
            self._ready_client(schema=False).command(DDL.format(table=self.table))
            self._schema_ready = True

        await self._call(work, writing=False, timeout=self._request_timeout)

    # -- LogStore --------------------------------------------------------------------

    async def write_batch(self, events: Sequence[ProcessedEvent]) -> int:
        if not events:
            return 0
        batch = common.first_per_identity(events)

        def work() -> int:
            rows = [_to_row(event) for event in batch]  # validate everything first
            client = self._ready_client()
            scopes: dict[tuple[UUID, UUID], list[str]] = {}
            for event in batch:
                scopes.setdefault((event.tenant_id, event.project_id), []).append(event.event_id)
            stored: set[tuple[UUID, UUID, str]] = set()
            lookup = (
                f"SELECT DISTINCT event_id FROM {self.table} WHERE {_SCOPE} "
                f"AND event_id IN {{ids:Array(String)}} AND {_VISIBLE}"
            )
            for (tenant_id, project_id), ids in scopes.items():
                for start in range(0, len(ids), _ID_CHUNK):
                    result = client.query(
                        lookup,
                        parameters={
                            **_scope_params(tenant_id, project_id),
                            "ids": ids[start : start + _ID_CHUNK],
                            "now_us": self._now_us(),
                        },
                        settings={"max_execution_time": math.ceil(self._request_timeout)},
                    )
                    stored.update((tenant_id, project_id, row[0]) for row in result.result_rows)
            fresh = [
                row
                for event, row in zip(batch, rows, strict=True)
                if (event.tenant_id, event.project_id, event.event_id) not in stored
            ]
            if fresh:
                client.insert(
                    self.table,
                    fresh,
                    column_names=list(COLUMNS),
                    column_type_names=list(COLUMN_TYPES),
                    settings=dict(INSERT_SETTINGS),
                )
            return len(fresh)

        return await self._call(work, writing=True, timeout=self._request_timeout)

    async def search(self, query: LogQuery) -> SearchPage:
        def work() -> SearchPage:
            sql, params = compile_search(self.table, query, self._now_us())
            rows = self._rows(sql, params, query.timeout_seconds)
            return SearchPage(
                events=tuple(_event(row) for row in rows[: query.limit]),
                has_more=len(rows) > query.limit,
            )

        return await self._call(work, writing=False, timeout=query.timeout_seconds + 1)

    async def get_event(
        self, tenant_id: UUID, project_id: UUID, event_id: str
    ) -> ProcessedEvent | None:
        def work() -> ProcessedEvent | None:
            sql = (
                f"SELECT {_SELECT} FROM {self.table} FINAL WHERE {_SCOPE} "
                f"AND event_id = {{event_id:String}} AND {_VISIBLE} "
                "ORDER BY ingested_at LIMIT 1"
            )
            params = {
                **_scope_params(tenant_id, project_id),
                "event_id": event_id,
                "now_us": self._now_us(),
            }
            rows = self._rows(sql, params, self._default_timeout)
            return _event(rows[0]) if rows else None

        return await self._call(work, writing=False, timeout=self._default_timeout + 1)

    async def fields(
        self, tenant_id: UUID, project_id: UUID, start: datetime, end: datetime, limit: int
    ) -> list[FieldInfo]:
        limit = max(0, min(limit, common.MAX_FIELDS_LIMIT))

        def work() -> list[FieldInfo]:
            params = {
                **_scope_params(tenant_id, project_id),
                "start_us": common.query_micros(start),
                "end_us": common.query_micros(end),
                "now_us": self._now_us(),
            }
            where = f"{_SCOPE} AND {_RANGE} AND {_VISIBLE}"
            names = common.DISCOVERABLE_TOP_LEVEL
            counts = ", ".join(f"countIf({name} != '')" for name in names)
            top = self._rows(
                f"SELECT {counts} FROM {self.table} FINAL WHERE {where}",
                params,
                self._default_timeout,
            )
            found = [
                FieldInfo(name=name, types=("string",), count=count)
                for name, count in zip(names, top[0] if top else (), strict=False)
                if count
            ]
            rows = self._rows(
                "SELECT field_name, arraySort(groupUniqArray(field_type)), count() AS n "
                f"FROM {self.table} FINAL "
                "ARRAY JOIN field_names AS field_name, field_types AS field_type "
                f"WHERE {where} GROUP BY field_name ORDER BY n DESC, field_name "
                "LIMIT {field_limit:UInt32}",
                {**params, "field_limit": limit},
                self._default_timeout,
            )
            found += [
                FieldInfo(name=name, types=tuple(types), count=count)
                for name, types, count in rows
            ]
            return found[:limit]

        return await self._call(work, writing=False, timeout=2 * self._default_timeout + 1)

    async def aggregate(
        self, query: LogQuery, interval_seconds: int, group_by: str | None
    ) -> list[AggregateBucket]:
        common.check_aggregate(query, interval_seconds, group_by)
        group = group_by if group_by is not None else "NULL"  # allowlisted above

        def work() -> list[AggregateBucket]:
            where, params = compile_where(query, self._now_us())
            interval = params.add(interval_seconds * 1_000_000, "Int64")
            limit = params.add(common.MAX_AGGREGATE_BUCKETS + 1, "UInt32")
            at = "toUnixTimestamp64Micro(timestamp)"
            rows = self._rows(
                f"SELECT {at} - positiveModulo({at}, {interval}) AS bucket, "
                f"{group} AS grp, count() FROM {self.table} FINAL WHERE {where} "
                f"GROUP BY bucket, grp ORDER BY bucket, grp LIMIT {limit}",
                params.values,
                query.timeout_seconds,
            )
            if len(rows) > common.MAX_AGGREGATE_BUCKETS:
                raise common.too_many_buckets()
            return [
                AggregateBucket(bucket_start=common.from_micros(bucket), group=grp, count=count)
                for bucket, grp, count in rows
            ]

        return await self._call(work, writing=False, timeout=query.timeout_seconds + 1)

    async def _delete(self, condition: str, params: dict[str, Any]) -> int:
        """Physically remove matching rows and wait for the mutation to finish."""

        def work() -> int:
            client = self._ready_client()
            result = client.query(
                f"SELECT uniqExact(tenant_id, project_id, event_id) FROM {self.table} "
                f"WHERE {condition}",
                parameters=params,
            )
            count = int(result.result_rows[0][0])
            if count:
                client.command(
                    f"ALTER TABLE {self.table} DELETE WHERE {condition}",
                    parameters=params,
                    settings={"mutations_sync": 2},
                )
            return count

        return await self._call(work, writing=True, timeout=self._request_timeout)

    async def delete_project(self, tenant_id: UUID, project_id: UUID) -> int:
        return await self._delete(_SCOPE, _scope_params(tenant_id, project_id))

    async def purge_expired(self, now: datetime) -> int:
        """TTL merges also remove expired rows, so this count can be lower than expected."""
        return await self._delete(
            "expires_at <= fromUnixTimestamp64Micro({now_us:Int64}, 'UTC')",
            {"now_us": common.query_micros(now)},
        )

    async def ping(self) -> None:
        def work() -> None:
            self._ready_client().query(f"SELECT 1 FROM {self.table} LIMIT 1")

        try:
            await self._call(work, writing=False, timeout=self._default_timeout)
        except QueryTimeout:
            # A readiness probe that times out means the server is unavailable.
            raise StorageUnavailable("Log storage did not answer in time") from None

    async def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        await asyncio.to_thread(self._executor.shutdown, True)
        if self._owns_client and self._client is not None:
            await asyncio.to_thread(self._client.close)
