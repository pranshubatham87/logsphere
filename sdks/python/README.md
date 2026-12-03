# LogSphere Python SDK (`logsphere_sdk`)

Sends logs to the LogSphere ingestion API from Python 3.12. It depends only on
`httpx` and the standard library.

## Use

```python
from logsphere_sdk import LogSphereClient

client = LogSphereClient(
    api_key=os.environ["LOGSPHERE_API_KEY"],
    endpoint="https://logs.example.com",   # base URL; /v1/ingest/logs is added
    environment="production",
    service="order-service",
)

client.info("Order created", order_id="ORD-100", amount=500)     # keywords become attributes
client.log("ERROR", "Payment failed", trace_id="abc123")          # keywords become event fields
client.emit({"msg": "any shape", "severity": "warn"})             # free-form event

client.close()   # flush with a deadline, then stop
```

With the standard `logging` module:

```python
import logging
from logsphere_sdk import LogSphereHandler

handler = LogSphereHandler(api_key=..., endpoint=..., service="order-service")
logging.getLogger().addHandler(handler)
logging.getLogger(__name__).warning("Slow payment", extra={"order_id": "ORD-1", "trace_id": "abc"})
```

`LogSphereHandler(client)` uses an existing client, which you close yourself.
`LogSphereHandler(api_key=..., ...)` creates its own client and closes it.

Create one client per process and reuse it. An unclosed client that has logged
stays alive until the process exits.

## What logging calls guarantee

- They are thread safe, never wait for the network, and never raise. They return
  `False` when the event was dropped. They do use CPU on the calling thread to
  copy and serialize the event, within fixed bounds.
- The constructor does raise `ValueError` for unusable configuration.
- One background thread sends batches over one reused connection.

## Delivery guarantee

**At-least-once, only while the process is alive and only within the retry
budget.** It is not durable and not exactly-once.

An event counts as delivered when the server answers `202`. Each event gets an
`event_id` when it is logged (yours is kept if it matches
`[A-Za-z0-9._:-]{1,128}`, otherwise it moves to `original_event_id`). Each batch
gets an `Idempotency-Key`. Both stay the same across retries, so when a response
is lost and the batch is sent again, the platform can recognise the duplicate by
event id.

### How events can be lost

| Cause | Counter in `client.stats().dropped` |
| --- | --- |
| Queue full (events or bytes) | `queue_full` |
| Retries exhausted (`max_attempts` or `max_retry_seconds`) during an outage or throttling | `retry_exhausted` |
| Permanent answer: any status that is not 202, 408, 413, 425, 429 or a retryable 5xx (including 400, 401, 403, redirects and other 2xx). The whole batch is dropped | `rejected` |
| `422`: the events the answer names in `error.details` are dropped and the rest are sent again. If it names none usably, or after 8 such rounds for one batch, what remains is dropped | `rejected` |
| One event too large even after truncation, or refused alone with 413 | `oversize` |
| Not a mapping, or it could not be serialized | `invalid` |
| Not sent before the `close()` or exit deadline | `shutdown` |
| Logged after `close()` | `closed` |
| Unexpected SDK failure, or the sender thread could not start | `internal` |

Events are also lost, **without any counter**, when the process crashes, is
killed (`SIGKILL`, out of memory, power loss), exits through `os._exit` (as
`multiprocessing` children do), or receives a signal such as `SIGTERM` that you
do not handle. In those cases call `client.close()` from your own handler. There
is no disk buffer.

A request already on the wire when the close deadline passes is not cancelled. It
stays counted in `stats().in_flight`, and its outcome is unknown if the process
exits.

Counters are only in memory. Export `client.stats()` if you need to alert on loss.
The SDK also logs rate limited warnings (at most one per kind per 30 s) to the
`logsphere_sdk` logger. They contain counts, status codes and error type names,
never the API key or event content.

## Queue and overflow

The queue holds at most `max_queue_events` (10 000) events and `max_queue_bytes`
(8 MiB) of serialized data. The batch being sent (at most one) is extra.

When it is full, `overflow="drop_newest"` (default) refuses the new event, and
`overflow="drop_oldest"` removes the oldest queued events to make room. Logging
never blocks to wait for space. Both policies count `queue_full`.

## Batching

A batch is sent when it reaches `max_batch_events` (500) or `max_batch_bytes`
(1 000 000), when its oldest event is `flush_interval` (2 s) old, or on
`flush()` and `close()`. Defaults stay within the server limits of 500 events and
1 MiB per request and 64 KiB per event. If your server uses lower limits, lower
`max_batch_events`, `max_batch_bytes` and `max_event_bytes` to match.

An event over `max_event_bytes` is cut down to its id, timestamp, level, service,
trace ids and the start of its message, and marked `logsphere_truncated`. A `413`
answer splits the batch in halves (each with a new `Idempotency-Key`).

## What the SDK changes so the server accepts an event

The server accepts or refuses a whole batch, so each event is made acceptable
before it is queued:

- Null characters in text become `U+FFFD`; invalid Unicode becomes `?`.
- Control characters in keys become `_`, an empty key becomes `_empty`, and keys
  are cut to 256 characters. Keys that then collide get a `~2`, `~3` suffix.
- At most about 990 object keys are kept per event, counted over all nesting
  levels. The rest are left out and the event is marked `logsphere_truncated`.
- Events with the same `event_id` are never put in one batch. All are sent, but
  the platform keeps one stored row per id, so use an id for one event only.
- `project`, if given, must be a UUID.

These match the server defaults. If a server is configured more strictly, only
the events it names in a `422` are lost.

Values that are not JSON are converted: dates to ISO 8601, `Decimal`, `UUID` and
unknown objects to text, bytes to text, `NaN` and infinity to text, cycles to
`[CIRCULAR]`. Nesting beyond 12 levels, very long strings and very large
structures are cut to `[TRUNCATED]`.

## Retries

Connection errors, timeouts, `408`, `425`, `429` and `5xx` (except 501 and 505)
are retried with exponential backoff and jitter, from `backoff_base` (0.5 s) up
to `backoff_max` (20 s), at most `max_attempts` (8) times and within
`max_retry_seconds` (60 s) per batch. `Retry-After` (seconds or date) is a
minimum wait. If it does not fit in the budget, the batch is dropped and later
batches wait for it (at most 5 minutes).

Batches are sent one at a time and in order, so during an outage the queue fills
and the overflow policy applies.

## Flush, close and exit

- `flush(timeout)` returns `True` only if everything queued at the time of the
  call was handled in time and no accepted event has been lost since the previous
  `flush()`.
- `close(timeout)` flushes within the deadline (default `shutdown_timeout`, 5 s),
  then stops. It is safe to call twice.
- At normal interpreter exit all open clients are closed together, so exit waits
  about one `shutdown_timeout`, not one per client.
- `logging` handler `flush()` and `close()` block for at most these timeouts.

## Fork

A forked child starts with an empty queue, fresh counters, its own thread and its
own connection. Events queued before the fork are sent only by the parent. This
is tested by simulation; a real `os.fork` test exists but runs only where `fork`
is available. Forking while other threads run carries the usual CPython risks.

## Security

- `http://` is refused except for `localhost`, `127.0.0.0/8` and `::1`, unless
  `allow_insecure_http=True`. Environment proxies are ignored for local http.
- Redirects are not followed, so the key is not forwarded elsewhere.
- The SDK never logs the key. Do not put it in your own log messages.
- The SDK does not redact your data. The platform redacts on its side, but you
  are responsible for what you send.
- `LogSphereHandler` ignores records from `logsphere_sdk`, `httpx`, `httpcore`,
  `h11`, `h2`, `hpack` and from its own sender thread, to prevent feedback loops.
