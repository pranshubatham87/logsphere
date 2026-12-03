"""Buffered, non-blocking log shipping to the LogSphere ingestion API.

Delivery is at-least-once while the process lives and within the retry budget.
It is not durable: queued events are in memory only. See README.md for every way
data can be lost.
"""

from __future__ import annotations

import atexit
import ipaddress
import logging
import math
import os
import random
import re
import threading
import time
import uuid
import weakref
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from logsphere_sdk._serialize import EVENT_ID_RE, clean_text, encode, to_json_object

logger = logging.getLogger("logsphere_sdk")
logger.addHandler(logging.NullHandler())

# Server limits the SDK stays within.
SERVER_MAX_EVENTS_PER_BATCH = 500
SERVER_MAX_REQUEST_BYTES = 1_048_576
SERVER_MAX_EVENT_BYTES = 65_536

DROP_REASONS = (
    "queue_full",  # the bounded queue was full
    "oversize",  # one event is too large even after truncation
    "invalid",  # not a mapping, or it could not be serialized
    "rejected",  # the server refused it permanently
    "retry_exhausted",  # retry budget used up
    "shutdown",  # not delivered before the close deadline
    "closed",  # logged after close()
    "internal",  # unexpected SDK failure
)

_ENVIRONMENT_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_API_KEY_RE = re.compile(r"[\x21-\x7e]{1,512}")
_WARNING_INTERVAL_SECONDS = 30.0
# How often one batch may be resent after the server names invalid events in it.
_MAX_REJECTION_ROUNDS = 8
_MAX_COOLDOWN_SECONDS = 300.0
_SHORT_FIELDS = ("event_id", "timestamp", "level", "service", "trace_id", "span_id", "request_id")

_worker_local = threading.local()
_clients: weakref.WeakSet[LogSphereClient] = weakref.WeakSet()
_fork_lock = threading.Lock()


def in_worker_thread() -> bool:
    """True on a thread that the SDK uses to send logs."""
    return getattr(_worker_local, "active", False)


@dataclass(frozen=True)
class ClientStats:
    enqueued: int  # accepted into the queue
    sent: int  # acknowledged by the server with 202
    batches_sent: int
    retries: int
    truncated: int  # shortened to fit the event size limit
    dropped: Mapping[str, int]  # by reason, see DROP_REASONS
    queued: int
    queued_bytes: int
    in_flight: int

    @property
    def dropped_total(self) -> int:
        return sum(self.dropped.values())


class _Item:
    __slots__ = ("data", "event_id", "queued_at", "seq")

    def __init__(self, seq: int, event_id: str, data: bytes, queued_at: float) -> None:
        self.seq = seq
        self.event_id = event_id
        self.data = data
        self.queued_at = queued_at


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _ingest_url(endpoint: str, allow_insecure_http: bool) -> tuple[str, bool]:
    """Return (url, trust_env). Error messages never repeat the endpoint."""
    try:
        url = httpx.URL(endpoint)
    except Exception:
        raise ValueError("endpoint is not a valid URL") from None
    if url.scheme not in ("http", "https") or not url.host:
        raise ValueError("endpoint must be an http or https URL")
    if url.userinfo or url.query or url.fragment:
        raise ValueError("endpoint must not contain credentials, a query or a fragment")
    local = _is_loopback(url.host)
    if url.scheme == "http" and not local and not allow_insecure_http:
        raise ValueError(
            "refusing to send the API key over plain http to a non-local host; "
            "use https or set allow_insecure_http=True"
        )
    # An environment proxy must not receive a plain http request meant for this machine.
    trust_env = not (url.scheme == "http" and local)
    return str(url).rstrip("/") + "/v1/ingest/logs", trust_env


def _invalid_indexes(response: httpx.Response, count: int) -> frozenset[int]:
    """Batch positions that a 422 answer names. Empty if the answer is not usable."""
    try:
        details = response.json()["error"]["details"]
        indexes = [entry["index"] for entry in details]
    except (ValueError, KeyError, TypeError, RecursionError):
        return frozenset()
    # type() rather than isinstance: true is not a position.
    if not all(type(index) is int and 0 <= index < count for index in indexes):
        return frozenset()
    return frozenset(indexes)


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after", "").strip()
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            seconds = (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            return None
    if not math.isfinite(seconds):
        return None
    return max(0.0, seconds)


class LogSphereClient:
    """Thread safe. Logging calls never block on the network and never raise.

    The constructor raises ValueError for unusable configuration.
    """

    def __init__(
        self,
        api_key: str,
        endpoint: str,
        *,
        environment: str = "production",
        project: str | None = None,
        service: str | None = None,
        max_queue_events: int = 10_000,
        max_queue_bytes: int = 8 * 1024 * 1024,
        overflow: str = "drop_newest",
        max_batch_events: int = SERVER_MAX_EVENTS_PER_BATCH,
        max_batch_bytes: int = 1_000_000,
        max_event_bytes: int = SERVER_MAX_EVENT_BYTES,
        flush_interval: float = 2.0,
        request_timeout: float = 10.0,
        max_attempts: int = 8,
        max_retry_seconds: float = 60.0,
        backoff_base: float = 0.5,
        backoff_max: float = 20.0,
        shutdown_timeout: float = 5.0,
        allow_insecure_http: bool = False,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] | None = None,
        rng: Callable[[], float] = random.random,
    ) -> None:
        if not isinstance(api_key, str) or not _API_KEY_RE.fullmatch(api_key):
            raise ValueError("api_key must be a non-empty string of printable ASCII characters")
        if not isinstance(environment, str) or not _ENVIRONMENT_RE.fullmatch(environment):
            raise ValueError("environment must match [A-Za-z0-9._-]{1,64}")
        if overflow not in ("drop_newest", "drop_oldest"):
            raise ValueError("overflow must be drop_newest or drop_oldest")
        if not 1 <= max_batch_events <= SERVER_MAX_EVENTS_PER_BATCH:
            raise ValueError(f"max_batch_events must be 1..{SERVER_MAX_EVENTS_PER_BATCH}")
        if not 512 <= max_event_bytes <= SERVER_MAX_EVENT_BYTES:
            raise ValueError(f"max_event_bytes must be 512..{SERVER_MAX_EVENT_BYTES}")
        if max_batch_bytes > SERVER_MAX_REQUEST_BYTES:
            raise ValueError(f"max_batch_bytes must be at most {SERVER_MAX_REQUEST_BYTES}")
        if max_queue_events < 1 or max_queue_bytes < max_event_bytes:
            raise ValueError("the queue must hold at least one event of the maximum size")
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        for name, value in (
            ("flush_interval", flush_interval),
            ("request_timeout", request_timeout),
            ("max_retry_seconds", max_retry_seconds),
            ("backoff_base", backoff_base),
            ("backoff_max", backoff_max),
        ):
            if not (math.isfinite(value) and value > 0):
                raise ValueError(f"{name} must be a positive number")
        if not (math.isfinite(shutdown_timeout) and shutdown_timeout >= 0):
            raise ValueError("shutdown_timeout must not be negative")

        head: dict[str, str] = {"environment": environment}
        if project is not None:
            try:
                head["project"] = str(uuid.UUID(str(project)))
            except ValueError:
                raise ValueError("project must be a UUID") from None
        if service is not None:
            service = clean_text(str(service), 256)
        self._prefix = encode(head)[:-1] + b',"events":['
        self._overhead = len(self._prefix) + len(b"]}")
        if max_batch_bytes < self._overhead + max_event_bytes:
            raise ValueError("max_batch_bytes is too small to hold one event of the maximum size")

        self._url, self._trust_env = _ingest_url(endpoint, allow_insecure_http)
        self.__api_key = api_key
        self.environment = environment
        self.service = service
        self.max_queue_events = max_queue_events
        self.max_queue_bytes = max_queue_bytes
        self.overflow = overflow
        self.max_batch_events = max_batch_events
        self.max_batch_bytes = max_batch_bytes
        self.max_event_bytes = max_event_bytes
        self.flush_interval = flush_interval
        self.request_timeout = request_timeout
        self.max_attempts = max_attempts
        self.max_retry_seconds = max_retry_seconds
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.shutdown_timeout = shutdown_timeout
        self._transport = transport
        self._clock = clock
        self._sleep = sleep or self._default_sleep
        self._rng = rng
        self._closing = False
        self._abandoned: list[Any] = []
        self._reset_state()
        _clients.add(self)

    def __repr__(self) -> str:  # never includes the key
        return f"<LogSphereClient environment={self.environment!r}>"

    def _reset_state(self) -> None:
        self._pid = os.getpid()
        self._cond = threading.Condition()
        self._interrupt = threading.Event()
        self._queue: deque[_Item] = deque()
        self._queue_bytes = 0
        self._next_seq = 0
        self._flush_seq = 0
        self._in_flight = 0
        self._in_flight_first = 0
        self._thread: threading.Thread | None = None
        self._http: httpx.Client | None = None
        self._not_before = 0.0
        self._deadline = 0.0
        self._abort = False
        self._closed = False
        self._enqueued = 0
        self._sent = 0
        self._batches_sent = 0
        self._retries = 0
        self._truncated = 0
        self._lost = 0  # accepted into the queue and later dropped
        self._lost_reported = 0  # losses already told to a flush() caller
        self._lost_at_close = 0
        self._dropped = dict.fromkeys(DROP_REASONS, 0)
        self._reported = dict.fromkeys(DROP_REASONS, 0)
        self._warned_at: dict[str, float] = {}

    def _reset_after_fork(self) -> None:
        """The child starts empty: the parent still owns and sends its queued events.

        The inherited connection is abandoned without closing it, because the
        parent is still using it. Locks are replaced as they may be held.
        """
        if self._http is not None:
            self._abandoned.append(self._http)
        closing = self._closing
        self._reset_state()
        self._closing = self._closed = closing

    def _check_process(self) -> None:
        if os.getpid() != self._pid:
            with _fork_lock:
                if os.getpid() != self._pid:
                    self._reset_after_fork()

    # --- logging calls -------------------------------------------------------

    def emit(self, event: Mapping[str, Any]) -> bool:
        """Queue one free-form event. False means it was dropped and counted."""
        try:
            self._check_process()
            if self._closing:
                return self._refuse("closed")
            data, detail = self._prepare(event)
            if data is None:
                return self._refuse(detail)
            return self._enqueue(detail, data)
        except Exception:
            try:
                return self._refuse("internal")
            except Exception:
                return False

    def log(
        self,
        level: str,
        message: str,
        /,
        *,
        attributes: Mapping[str, Any] | None = None,
        **fields: Any,
    ) -> bool:
        """Keyword fields (service, trace_id, timestamp, ...) are top level event fields."""
        event: dict[str, Any] = {**fields, "level": level, "message": message}
        if attributes:
            event["attributes"] = attributes
        return self.emit(event)

    def debug(self, message: str, /, **attributes: Any) -> bool:
        return self.log("DEBUG", message, attributes=attributes)

    def info(self, message: str, /, **attributes: Any) -> bool:
        return self.log("INFO", message, attributes=attributes)

    def warning(self, message: str, /, **attributes: Any) -> bool:
        return self.log("WARN", message, attributes=attributes)

    def error(self, message: str, /, **attributes: Any) -> bool:
        return self.log("ERROR", message, attributes=attributes)

    def critical(self, message: str, /, **attributes: Any) -> bool:
        return self.log("FATAL", message, attributes=attributes)

    def _refuse(self, reason: str) -> bool:
        with self._cond:
            self._dropped[reason] += 1
        return False

    def _prepare(self, event: Mapping[str, Any]) -> tuple[bytes | None, str]:
        """Copy and serialize on the caller's thread, so later mutation has no effect.

        Returns (data, event_id), or (None, drop reason).
        """
        if not isinstance(event, Mapping):
            return None, "invalid"
        try:
            body = to_json_object(event, self.max_event_bytes)
            given = body.get("event_id")
            if not (isinstance(given, str) and EVENT_ID_RE.fullmatch(given)):
                if given is not None:
                    body["original_event_id"] = given
                body["event_id"] = uuid.uuid4().hex
            body.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
            if self.service is not None:
                body.setdefault("service", self.service)
            event_id = body["event_id"]
            data = encode(body)
            if len(data) <= self.max_event_bytes:
                return data, event_id
            data = encode(self._shrink(body))
        except Exception:
            return None, "invalid"
        if len(data) > self.max_event_bytes:
            return None, "oversize"
        with self._cond:
            self._truncated += 1
        return data, event_id

    def _shrink(self, body: dict[str, Any]) -> dict[str, Any]:
        """Keep identity, routing fields and the start of the message."""
        small: dict[str, Any] = {"logsphere_truncated": True}
        for name in _SHORT_FIELDS:
            value = body.get(name)
            if isinstance(value, str):
                small[name] = value if name == "event_id" else clean_text(value, 128)
        message = body.get("message")
        if isinstance(message, str):
            small["message"] = clean_text(message, self.max_event_bytes // 16)
        return small

    def _enqueue(self, event_id: str, data: bytes) -> bool:
        with self._cond:
            if self._closing:
                self._dropped["closed"] += 1
                return False
            if not self._ensure_worker():
                self._dropped["internal"] += 1
                return False
            while (
                len(self._queue) >= self.max_queue_events
                or self._queue_bytes + len(data) > self.max_queue_bytes
            ):
                self._dropped["queue_full"] += 1
                if self.overflow == "drop_newest":
                    return False
                oldest = self._queue.popleft()
                self._queue_bytes -= len(oldest.data)
                self._lost += 1
            self._next_seq += 1
            self._queue.append(_Item(self._next_seq, event_id, data, self._clock()))
            self._queue_bytes += len(data)
            self._enqueued += 1
            # The worker only needs waking to start its timer or to send a full batch.
            if len(self._queue) == 1 or self._batch_is_full():
                self._cond.notify_all()
            return True

    def _batch_is_full(self) -> bool:
        count = len(self._queue)
        return count >= self.max_batch_events or (
            self._overhead + self._queue_bytes + count - 1 >= self.max_batch_bytes
        )

    # --- worker --------------------------------------------------------------

    def _ensure_worker(self) -> bool:
        """Start the sender thread on first use. Caller holds the condition."""
        if self._thread is not None and self._thread.is_alive():
            return True
        thread = threading.Thread(target=self._run, name="logsphere-sender", daemon=True)
        try:
            thread.start()
        except RuntimeError:  # interpreter is shutting down, or out of threads
            return False
        self._thread = thread
        return True

    def _run(self) -> None:
        _worker_local.active = True
        cond = self._cond
        try:
            while (batch := self._next_batch(cond)) is not None:
                self._deliver(batch)
                self._report_drops()
        finally:
            # A sender replaced by a fork reset must not touch the new state.
            if cond is self._cond:
                self._report_drops()
                self._close_http()

    def _next_batch(self, cond: threading.Condition) -> list[_Item] | None:
        """Block until a batch is due. None means the worker should exit."""
        with cond:
            while True:
                if cond is not self._cond:
                    return None
                if self._abort or (self._closing and not self._queue):
                    return None
                now = self._clock()
                if self._closing and now >= self._deadline:
                    self._drop_queue()
                    return None
                wait: float | None = None
                if self._queue:
                    if self._closing:
                        break
                    head = self._queue[0]
                    age = now - head.queued_at
                    if self._not_before > now:
                        wait = self._not_before - now
                    elif (
                        self._batch_is_full()
                        or head.seq <= self._flush_seq
                        or age >= self.flush_interval
                    ):
                        break
                    else:
                        wait = self.flush_interval - age
                cond.wait(wait)
            batch: list[_Item] = []
            size = self._overhead
            ids: set[str] = set()
            while self._queue and len(batch) < self.max_batch_events:
                head = self._queue[0]
                added = len(head.data) + (1 if batch else 0)
                if batch and size + added > self.max_batch_bytes:
                    break
                # The server refuses a repeated id within a batch: send it in the next.
                if head.event_id in ids:
                    break
                ids.add(head.event_id)
                item = self._queue.popleft()
                self._queue_bytes -= len(item.data)
                size += added
                batch.append(item)
            self._in_flight = len(batch)
            self._in_flight_first = batch[0].seq
            return batch

    def _drop_queue(self) -> None:
        """Caller holds the condition."""
        count = len(self._queue)
        self._dropped["shutdown"] += count
        self._lost += count
        self._queue.clear()
        self._queue_bytes = 0
        self._cond.notify_all()

    def _deliver(self, batch: list[_Item]) -> None:
        parts = deque([batch])
        rejection_rounds = 0
        while parts:
            part = parts.popleft()
            try:
                outcome, invalid = self._send(part)
            except Exception as exc:
                self._warn("internal", "unexpected SDK failure (%s)", type(exc).__name__)
                outcome, invalid = "internal", frozenset()
            if outcome == "split":
                middle = len(part) // 2
                parts.extendleft((part[middle:], part[:middle]))
                continue
            next_unresolved = part[-1].seq + 1
            if invalid and rejection_rounds < _MAX_REJECTION_ROUNDS:
                # Drop only the events the server named and send the others again.
                rejection_rounds += 1
                kept = [item for index, item in enumerate(part) if index not in invalid]
                part = [item for index, item in enumerate(part) if index in invalid]
                if kept:
                    parts.appendleft(kept)
                    next_unresolved = kept[0].seq
            with self._cond:
                self._in_flight -= len(part)
                self._in_flight_first = next_unresolved
                if outcome == "sent":
                    self._sent += len(part)
                    self._batches_sent += 1
                else:
                    self._dropped[outcome] += len(part)
                    self._lost += len(part)
                self._cond.notify_all()

    def _client(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(
                transport=self._transport,
                trust_env=self._trust_env,
                follow_redirects=False,
                limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
            )
        return self._http

    def _close_http(self) -> None:
        http, self._http = self._http, None
        if http is not None:
            try:
                http.close()
            except Exception:
                logger.debug("could not close the HTTP client")

    def _send(self, part: list[_Item]) -> tuple[str, frozenset[int]]:
        """Send one batch with retries.

        Returns "sent", "split" or a drop reason, and for a 422 answer the batch
        positions that the server found invalid.
        """
        nothing: frozenset[int] = frozenset()
        body = self._prefix + b",".join(item.data for item in part) + b"]}"
        # One key per distinct batch, unchanged across its retries.
        headers = {
            "Authorization": f"Bearer {self.__api_key}",
            "Content-Type": "application/json",
            "Idempotency-Key": uuid.uuid4().hex,
            "User-Agent": "logsphere-python-sdk",
        }
        give_up_at = self._clock() + self.max_retry_seconds
        attempt = 0
        while True:
            if self._abort:
                return "shutdown", nothing
            now = self._clock()
            remaining = give_up_at - now
            if self._closing:
                if now >= self._deadline:
                    return "shutdown", nothing
                remaining = min(remaining, self._deadline - now)
            attempt += 1
            server_delay: float | None = None
            try:
                response = self._client().post(
                    self._url,
                    content=body,
                    headers=headers,
                    timeout=max(0.05, min(self.request_timeout, remaining)),
                )
            except Exception as exc:
                # Only the type: transport messages can quote headers.
                failure = type(exc).__name__
            else:
                status = response.status_code
                if status == 202:
                    return "sent", nothing
                if status == 413:
                    if len(part) > 1:
                        return "split", nothing
                    self._warn("oversize", "the server refused an event as too large")
                    return "oversize", nothing
                if not (status in (408, 425, 429) or (status >= 500 and status not in (501, 505))):
                    self._warn("rejected", "the server rejected events: HTTP %d", status)
                    invalid = _invalid_indexes(response, len(part)) if status == 422 else nothing
                    return "rejected", invalid
                server_delay = _retry_after(response)
                failure = f"HTTP {status}"

            ceiling = min(self.backoff_max, self.backoff_base * 2 ** min(attempt - 1, 30))
            delay = ceiling / 2 + self._rng() * ceiling / 2
            if server_delay is not None:
                delay = max(delay, server_delay)
            if attempt >= self.max_attempts or self._clock() + delay >= give_up_at:
                if server_delay is not None:
                    # Later batches must also leave the server alone.
                    self._not_before = self._clock() + min(server_delay, _MAX_COOLDOWN_SECONDS)
                self._warn(
                    "retry_exhausted", "giving up after %d attempts (%s)", attempt, failure
                )
                return ("shutdown" if self._closing else "retry_exhausted"), nothing
            if not self._pause(delay):
                return "shutdown", nothing
            with self._cond:
                self._retries += 1

    def _pause(self, delay: float) -> bool:
        """Wait before a retry. False if closing leaves no time for it."""
        end = self._clock() + delay
        while True:
            if self._abort or (self._closing and end >= self._deadline):
                return False
            left = end - self._clock()
            if left <= 0:
                return True
            self._sleep(left)

    def _default_sleep(self, seconds: float) -> None:
        if self._interrupt.is_set():
            time.sleep(min(seconds, 0.1))
        else:
            self._interrupt.wait(seconds)  # close() ends this early

    def _warn(self, key: str, message: str, *args: Any) -> None:
        """Rate limited. Only called on the sender thread, so the app is never slowed."""
        now = self._clock()
        last = self._warned_at.get(key)
        if last is None or now - last >= _WARNING_INTERVAL_SECONDS:
            self._warned_at[key] = now
            try:
                logger.warning(message, *args)
            except Exception:
                pass  # a broken application handler must not stop delivery

    def _report_drops(self) -> None:
        for reason in ("queue_full", "shutdown"):
            count = self._dropped[reason]
            if count > self._reported[reason]:
                self._reported[reason] = count
                self._warn(f"drops_{reason}", "%d events dropped so far (%s)", count, reason)

    # --- flush, close, statistics --------------------------------------------

    def _resolved(self, target: int) -> bool:
        """Every event up to sequence number target was delivered or dropped."""
        if self._in_flight and self._in_flight_first <= target:
            return False
        return not self._queue or self._queue[0].seq > target

    def flush(self, timeout: float | None = None) -> bool:
        """Send what is queued now and wait, at most timeout seconds.

        True only if all of it was handled in time and no accepted event has been
        lost since the previous flush() returned.
        """
        try:
            self._check_process()
            if in_worker_thread():
                return False  # waiting here would deadlock
            timeout = self.shutdown_timeout if timeout is None else max(0.0, timeout)
            with self._cond:
                target = self._next_seq
                lost_before = self._lost_reported
                self._flush_seq = max(self._flush_seq, target)
                if self._queue and not self._closing:
                    self._ensure_worker()
                self._cond.notify_all()
                done = self._cond.wait_for(lambda: self._resolved(target), timeout)
                nothing_lost = self._lost == lost_before
                self._lost_reported = self._lost
                return done and nothing_lost
        except Exception:
            return False

    def close(self, timeout: float | None = None) -> bool:
        """Flush within the deadline, then stop. Later log calls are dropped.

        True only if everything pending was delivered and no loss is left
        unreported by flush(). Safe to call twice.
        A request already on the wire may outlive the deadline on its daemon thread.
        """
        try:
            self._check_process()
            timeout = self.shutdown_timeout if timeout is None else max(0.0, timeout)
            self._begin_close(timeout)
            return self._finish_close(timeout)
        except Exception:
            return False

    def _begin_close(self, timeout: float) -> None:
        with self._cond:
            if not self._closing:
                self._deadline = self._clock() + timeout
                self._lost_at_close = self._lost_reported
                self._closing = True
            self._interrupt.set()
            self._cond.notify_all()

    def _finish_close(self, timeout: float) -> bool:
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)
        with self._cond:
            if not self._closed:
                if thread is not None and thread.is_alive():
                    self._abort = True  # no further attempts after the current request
                self._drop_queue()
                self._closed = True
            result = self._in_flight == 0 and self._lost == self._lost_at_close
        _clients.discard(self)
        return result

    def __enter__(self) -> LogSphereClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def stats(self) -> ClientStats:
        self._check_process()
        with self._cond:
            return ClientStats(
                enqueued=self._enqueued,
                sent=self._sent,
                batches_sent=self._batches_sent,
                retries=self._retries,
                truncated=self._truncated,
                dropped=dict(self._dropped),
                queued=len(self._queue),
                queued_bytes=self._queue_bytes,
                in_flight=self._in_flight,
            )


def _close_all_at_exit() -> None:
    """Close every open client together, so the total wait is one timeout, not their sum."""
    started = time.monotonic()
    pending = [c for c in list(_clients) if c._pid == os.getpid()]
    for client in pending:
        try:
            client._begin_close(client.shutdown_timeout)
        except Exception:
            logger.debug("could not close a client at exit")
    for client in pending:
        left = client.shutdown_timeout - (time.monotonic() - started)
        try:
            client._finish_close(max(0.0, left))
        except Exception:
            logger.debug("could not close a client at exit")


def _reset_all_in_child() -> None:
    global _fork_lock
    _fork_lock = threading.Lock()
    for client in list(_clients):
        client._reset_after_fork()


# Registered after logging's own exit hook, so it runs before logging shuts down.
atexit.register(_close_all_at_exit)
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_all_in_child)
