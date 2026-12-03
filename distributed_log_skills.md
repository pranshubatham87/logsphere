---
name: distributed-logging-engineering
description: Use when designing, implementing, debugging, testing, reviewing or scaling distributed logging and observability pipelines (structured logs, trace/request context, Alloy, Loki, Prometheus, OpenTelemetry Collector, Tempo, Alertmanager) or distributed log brokers (append-only partitioned logs, replication, consumers, recovery).
---

# Distributed Logging Engineering

## 0. Provenance: read this first

**Primary source:** [Distributed Logging & Observability — Complete Learning Guide](https://docs.google.com/document/d/1VUiAox1Z9OD8aVMx_5wWgDAkTtxc70MmG-2kUDjCzxg/edit?usp=sharing), a 15-lesson course (Python, FastAPI, Docker Compose, structlog, OpenTelemetry, Grafana Alloy, Loki, Prometheus, Tempo, Grafana, Alertmanager). Read in full on 2026-11-30.

**The source does not cover log broker internals.** Partitions, offsets, segments, fsync, replication, leader election, quorums, consumer groups and compaction are absent from it. It mentions a message broker only in passing. All such material here is supplementary.

| Tag | Meaning |
| --- | --- |
| `[C n]` | From course lesson n. `[C intro]` is the opening guide before Lesson 1. A course claim is not automatically correct (see section 3.9). |
| `[S Rn]` | Supplementary, or a course claim, checked against reference Rn (section 21). |
| `[S?]` | Supplementary engineering practice **not** checked against a reference here. Verify before relying on it. |
| `[REVIEW]` | Found by reading the course code or queries. Not executed. Reproduce before reporting it as a bug. |

Untagged "must/never" statements are behavior rules for Claude Code.

Version-specific facts are as of 2026-11-30. Re-check them against the versions pinned in the project.

---

## 1. Skill identity

**Purpose:** make Claude Code engineer logging systems by stating guarantees, analyzing failures and proving behavior, not by generating configuration that merely starts.

**Pick the track before doing anything else.** "Distributed log" has two meanings.

| Track | The system | Typical words | Basis |
| --- | --- | --- | --- |
| **A. Log and telemetry pipeline** | Services emit logs, traces, metrics that are collected, stored, queried, alerted on | Loki, Alloy, structlog, trace_id, dashboard, SLO | Course + verification |
| **B. Log broker / replicated log** | A system that stores ordered records durably and serves them to consumers | partition, offset, replica, leader, WAL, consumer group | Supplementary only |

If the request is ambiguous, ask one question. A Track A system may *use* a Track B system as a buffer; then both apply.

**Activate for:** building or changing either system, adding replication, partitioning or consumers, fixing loss, duplication, ordering or correlation bugs, reliability and performance work, failure investigation, recovery, tests, architecture and code review.

**Do not activate for:** adding an ordinary log statement with no schema, security or volume implication; database transaction logs that the project only consumes through a database API; generic web, UI or business-logic work; choosing a vendor with no engineering task attached.

---

## 2. Engineering mindset

Priority when goals conflict: **correctness → durability → security → reliability and failure behavior → observability → maintainability → performance and scale.** Reorder only when the user states a requirement that does so, and record it.

- Never weaken an ordering, durability, delivery or security guarantee to gain performance without stating the loss and getting the user's agreement.
- State every guarantee with its failure boundary: "survives process crash" is different from "survives power loss", "survives one node loss" and "survives a 10-minute backend outage".
- A started container, a 200 response, a green dashboard and a loaded config each prove very little. Verify the actual behavior `[C 14, C 15]`.
- Telemetry failure should not break business requests, and telemetry failure must be visible `[C 14]`.
- Treat the course's code as teaching material. It says itself that it is a learning setup `[C 2, C 3, C 15]`.
- Do not invent a recovery mechanism. If it is not implemented, say "not handled".

---

## 3. Knowledge foundation: Track A (course-derived)

### 3.1 Signals and identifiers

| Signal | Answers | Store in this stack |
| --- | --- | --- |
| Logs | What happened | Loki |
| Metrics | How much, how often | Prometheus |
| Traces | Where time and failures occurred | Tempo |

They complement each other; none replaces another `[C intro]`.

| Identifier | Created by | Rules |
| --- | --- | --- |
| `request_id` | Gateway | Fresh per public request; propagated explicitly in `X-Request-ID` `[C 9]` |
| `client_request_id` | External client | Untrusted metadata, validated and stored separately `[C 9]` |
| `correlation_id` | Application | Links a business workflow `[C intro]` |
| `trace_id` (32 hex) | OpenTelemetry | Shared by all spans in a trace `[C 3]` |
| `span_id` (16 hex) | OpenTelemetry | One operation; has a parent `[C 3]` |

None of these proves identity or authorization `[C 8, C 9]`.

### 3.2 Pipelines in the course architecture `[C 7, C 15]`

```
Logs:    service stdout -> Docker log driver -> Alloy -> Loki ---------> Grafana
Metrics: service /metrics <- Prometheus (pull) -----------------------> Grafana
Traces:  SDK BatchSpanProcessor -> OTel Collector -> Tempo -----------> Grafana
Alerts:  Prometheus rules -> Alertmanager -> receiver
```

Alloy and the Collector can each handle more signals; the course deliberately splits them `[C 13]`.

**Every arrow is a place to lose data.** For each one, know the buffer, its bound, whether it is persistent, the retry limit, the overflow behavior and the counter that exposes loss (section 7).

### 3.3 Structured logging `[C 1, C 2, C 3, C 8, C 10]`

- One JSON object per line to stdout. The application must not depend on the log backend.
- Common schema: `timestamp`, `level`, `event`, `service`, `request_id`, `trace_id`, `span_id`, optional `message`; add `duration_ms`, error fields and business IDs as needed.
- `event` is a stable machine-readable name. Do not interpolate values into it.
- structlog order matters: `merge_contextvars`, level, timestamp, trace context, redaction, exception formatting, `JSONRenderer` last. Place redaction **after** exception formatting if exception text must be scrubbed (3.9 #4).
- Bind request context with `contextvars` and clear it in `finally`. Context variables do not cross HTTP or message boundaries.
- Handle absent or invalid span context. An unsampled trace can leave a `trace_id` in logs with nothing stored in Tempo `[C 8]`.
- Unify standard-library and Uvicorn logs with the same format; the course config covers only structlog calls `[C 1, C 3]`.
- Never log passwords, tokens, API keys, card data or unnecessary personal data. Key-name redaction is defense in depth only `[C 8]`.

### 3.4 Context propagation and trust boundary `[C 3, C 9]`

- Internally use W3C `traceparent` via OpenTelemetry instrumentation; do not hand-build it.
- For message queues, carry trace context in message headers `[C intro]`.
- Public gateway policy chosen by the course: new internal `request_id`; drop client `traceparent`, `tracestate`, `baggage`; start a new root trace. This is a policy choice; trusted upstreams may be allowed to continue traces.
- The W3C spec permits restarting a trace at a front gate, and warns that naively continuing public requests with the sampled flag set can be abused for tracing overhead or forged trace-ID collisions `[S R1]`.
- The trust middleware must wrap **outside** OpenTelemetry instrumentation, and the server must serve the outer app `[C 9]`.
- Use pure ASGI middleware. Starlette documents that `BaseHTTPMiddleware` prevents `ContextVar` changes from propagating upwards `[S R2]`.
- Internal services must not be publicly reachable if they trust gateway headers; authenticate service-to-service calls (for example mTLS) `[C 9]`.
- Apply the strip-and-replace policy at the public edge only. Internal services must **preserve** a validated gateway ID.

### 3.5 Collection, processing, Loki `[C 4, C 10]`

- Label only bounded values (`job`, `container`, `service`, `environment`, `level`). Never label `request_id`, `trace_id`, `span_id`, user or order IDs. Loki performs poorly with high-cardinality labels; use log fields or structured metadata `[S R3]`.
- `stage.json` has `drop_malformed`, default `false` `[S R4]`. Keep malformed lines and count them.
- `stage.match` takes a LogQL stream selector plus line filters, and the documented example promotes an extracted value with `stage.labels` before selecting on it `[S R4]`. Assume extracted-only fields cannot be selected, and test.
- `stage.multiline`: every line not matching `firstline` joins the previous block; defaults `max_wait_time` 3s, `max_lines` 128 `[S R4]`. Apply only to sources that really emit multiline text, or unrelated lines merge.
- Fix schema inconsistency at the producer, not in the collector.
- Filtering is deliberate data loss: name a drop reason, count it, and never blanket-drop in a way that removes incident evidence.
- The Docker socket is highly privileged; a read-only mount does not make the API read-only `[C 4]`.

### 3.6 Delivery and durability limits (verified)

| Stage | Behavior to account for |
| --- | --- |
| Docker `json-file` | `max-size` defaults to unlimited, so no rotation; with rotation, files beyond `max-file` are removed `[S R5]`. Unread data in removed files is gone `[S?]`. |
| `loki.source.docker` | Stores read offsets in a positions file so it can resume after restart `[S R6]`. Persist Alloy's `--storage.path`. |
| `loki.write` | Defaults: backoff 500ms to 5m, `max_backoff_retries` 10 (0 = forever). 429 is retried by default; other 4xx never. `loki_write_dropped_entries_total` counts entries dropped after all retries. WAL is experimental and disabled by default `[S R7]`. A long Loki outage can therefore lose logs. |
| SDK `BatchSpanProcessor` | `maxQueueSize` default 2048; further spans are **dropped** `[S R8]`. Call provider shutdown on exit to flush `[S?]`. |
| Collector sending queue | Default size 1000, measured in requests; when full, data is typically dropped; `block_on_overflow` default false. Retry `max_elapsed_time` default 300s, 0 = never stop `[S R9]`. |
| `file_storage` | Persists the queue; per-write `fsync` is an opt-in setting; the directory must exist unless `create_directory` is set `[S R10]`. Check the container user can write the volume `[S?]`. |
| `batch` processor | Data held in it is in memory, ahead of the exporter queue `[S?]`. Do not claim the persistent queue covers it. |
| `memory_limiter` | Put first. Over limit it refuses data with a retryable error; data is lost if the preceding component does not retry `[S R11]`. |

Course Collector limits (`limit_mib: 400`, `queue_size: 1000`) are examples; size from the container allocation `[C 8]`.

### 3.7 Metrics, SLOs, alerting `[C 5, C 6, C 11, C 12]`

- Counter, gauge, histogram, summary. Use histograms for percentiles aggregated across instances.
- Label with route templates, never raw URLs or unique IDs.
- Check real metric names and labels on `/metrics` before writing PromQL.
- `prometheus-fastapi-instrumentator` defaults: `http_requests_total{handler,method,status}` with status grouped as `2xx`/`5xx`; `http_request_duration_seconds{handler,method}` with buckets only 0.1, 0.5, 1; `http_request_duration_highr_seconds` with many buckets and no labels `[S R12]`.
- Multiple worker processes need `prometheus_client` multiprocess mode (`PROMETHEUS_MULTIPROC_DIR`) `[S R13]`.
- RED for services, USE for resources.
- SLI = measured; SLO = target **with a window**; error budget = 1 − SLO; burn rate = observed error ratio / budget.
- Define valid and failed requests explicitly (4xx, 429, business failures returning 200).
- 99.9% SLO multiwindow starting points: page 1h+5m at 14.4×; page 6h+30m at 6×; ticket 3d+6h at 1×. Low-traffic services need different treatment `[S R14]`.
- Prometheus local retention defaults to 15d `[S R15]`; a 30d budget query needs longer retention.
- `up == 1` proves only that the scrape worked.
- Handle no-traffic, absent series and service-down separately from error ratio.
- Alert lifecycle: inactive → pending (`for`) → firing → resolved. Alertmanager groups, deduplicates, routes, inhibits, silences. Inhibition and silencing suppress notifications; they fix nothing. Every silence needs reason, owner, expiry. Firing does not prove delivery.
- Page on user impact; each critical alert needs a runbook; postmortems are blameless.

### 3.8 Operations `[C 8, C 13]`

- Sampling: head sampling (`ParentBased(TraceIdRatioBased(p))`) is cheap but cannot guarantee errors are kept; tail sampling needs span buffering, capacity planning and trace affinity.
- Pin image versions or digests; avoid `latest`; test upgrades; keep a rollback plan.
- Set resource limits from measured load. Too low causes kills and loss.
- Health checks must use a binary that exists in the image. `depends_on` does not provide later recovery. Separate liveness from readiness; do not make business readiness depend on telemetry backends.
- Persistent volumes are not backups. `docker compose down -v` deletes named volumes. Back up consistently, off-host, encrypted, and test restore. State RPO and RTO.
- Loki retention is off by default (logs kept forever). It needs `compactor.retention_enabled: true`, `delete_request_store`, a 24h index period and a `retention_period`; changes are not retroactive; run one compactor `[S R16]`.
- Single-host Compose is not high availability. Two Prometheus replicas do not share a database. Scale Loki and Tempo with distributed modes and object storage.
- Monitor the monitoring: scrape failures, ingestion and export failures, dropped and refused data, queue utilization, disk, memory, notification failures.

### 3.9 Known defects and traps in the course material

Check for these whenever a project was built from the course.

| # | Lesson | Problem | Fix and proof | Basis |
| --- | --- | --- | --- | --- |
| 1 | 7 | `tempo:3.0.0` is paired with top-level `ingester:` and `compactor:` blocks. Tempo 3.0 removed them. | Pin a 2.x image or migrate the config (`tempo-cli migrate config --mode=monolithic`); retention moves out of the old block, so check the 3.0 configuration reference; monolithic mode needs no Kafka. Start Tempo and query a trace. | `[S R17]`, not run |
| 2 | 10 | Health-check drop uses `{event="health_check"}` although `event` is not a label, and the app emits `health_check_requested`. | Use a label selector with a line filter, or promote nothing and use `stage.drop` on content. Confirm via drop counter and query. Avoid making `event` a label if unbounded. | `[REVIEW]`, `[S R4]` |
| 3 | 2, 9 | Request middleware always creates a new UUID, so a downstream service replaces the gateway's ID. No downstream acceptance code is given. | Internal services validate and reuse the trusted ID; gateway alone generates. Test one ID across all hops. | `[REVIEW]` |
| 4 | 8 | Redaction runs before `format_exc_info`, matches only exact lower-case top-level keys. | Reorder, normalize case, recurse, prefer allowlists; test with canary secrets in nested data, URLs and exception messages. | `[REVIEW]` |
| 5 | 3, 9 | `service` is bound only on the logger returned by `configure_logging`; middleware using `structlog.get_logger()` omits it, so those lines lack the `service` label. | Add `service` with a processor. Assert every line has it. | `[REVIEW]` |
| 6 | 9 | Gateway returns `response.json()` only, so a downstream 4xx/5xx becomes HTTP 200 and corrupts error metrics. Course HTTPX calls also lack explicit timeout and connection-error handling. | Map status codes, set timeouts, reuse the client, handle transport errors. Test with the dependency failing and stopped. | `[REVIEW]` |
| 7 | 5, 6, 15 | p95 on the instrumentator's `http_request_duration_seconds` interpolates over three buckets; its histogram has no `status` label. | Configure buckets around the SLO or use custom metrics (Lesson 11). Do not combine both metric sets. | `[S R12]` |
| 8 | 11 | With no 5xx series, the error-ratio numerator is empty, so availability shows no data instead of 100%. | Default the numerator to zero (`or vector(0)`) while still treating zero traffic as unknown. Unit-test rules with `promtool test rules`. | `[REVIEW]`, `[S?]` |
| 9 | 7, 8 | Collector exporter name `otlphttp` is a deprecated alias of `otlp_http` on current main. | Use the name supported by the pinned version; validate the config. | `[S R18]` |
| 10 | intro, 4 | Queries filter `"ERROR"` while structlog emits `error`; line filters are case-sensitive. | Filter on `level="error"`. | `[REVIEW]` |
| 11 | 12 | Lesson 12 appears twice with different Alertmanager images, receivers and `send_resolved` settings. `group_by` includes `alertname`, so different alert names are not grouped together. | Keep one config; verify grouping and resolved notices. | `[REVIEW]` |
| 12 | 14 | The metrics test only proves a metric is registered; the end-to-end test is pseudocode; `settings.TESTING_MODE` is not defined. | Assert counter deltas and query backends with bounded polling. Default testing mode off. | `[C 14]`, `[REVIEW]` |
| 13 | 4, 13 | Versions differ between lessons and some images use `latest`; imports alternate between `common.` and `shared.common.`. | Follow the project's actual layout and pins. | `[REVIEW]` |

---

## 3B. Knowledge foundation: Track B (supplementary, not in the course)

### 3B.1 Core model

- A topic is split into ordered partitions; a consumer's position is the offset of the next record `[S R19]`. Do not promise ordering across partitions.
- Offsets are permanent positions; compaction removes records without renumbering or reordering `[S R19]`.
- Consumption does not delete data; retention and compaction do `[S?]`. This is the main difference from a work queue.
- Partition key choice fixes ordering scope and load balance. Changing partition count can remap keys `[S?]`.

### 3B.2 Storage

- Segmented log: one active segment, sealed older ones. In Kafka, retention and cleaning act on whole segment files; defaults include `segment.bytes` 1 GiB, `segment.ms` and `retention.ms` 7 days, no size retention limit `[S R20]`.
- Compaction (Kafka): a reader progressing from the start sees at least the final state of each key; a null payload is a tombstone, itself removed after `delete.retention.ms` (default 1 day), so very slow consumers can miss deletes `[S R19, R20]`.
- Record framing: length, checksum, offset, attributes. Validate length before allocating `[S?]`.
- Indexes (offset, time) should be derivable from the log and rebuildable `[S?]`.
- Recovery: scan from the last known durable point, verify checksums, truncate only an incomplete or corrupt **uncommitted tail**. Corruption before committed data must stop the node or repair from a replica, never be silently skipped `[S?]`.

### 3B.3 Durability

- `write()` success means the data may still be only in memory. `fsync` flushes file data to the device `[S R21]`.
- `fsync` on a file does not necessarily persist its directory entry; fsync the directory after creating or renaming segments `[S R21]`.
- Treat an `fsync` error as fatal for that data; do not retry and report success `[S?]`.
- Two valid strategies: fsync before acknowledging (group commit amortizes cost), or rely on replication. Kafka does not require per-write fsync and recommends replication over forced flush settings; a rejoining replica must resync lost unflushed data `[S R19, R20]`. Without fsync, correlated power loss across replicas can lose acknowledged data `[S?]`.

### 3B.4 Replication and commit

Do not assume a protocol. Choose, then follow that protocol's rules completely.

| | ISR style (Kafka) | Majority consensus (Raft) |
| --- | --- | --- |
| Commit | All in-sync replicas have applied the record | Entry from the current term stored on a majority |
| Failure tolerance | Depends on replication factor, ISR size and `min.insync.replicas` | A minority of voters may fail |
| Main risk | ISR shrinking to one | Unavailable without a majority |

Kafka facts:

- Consumers receive only committed messages `[S R19]`.
- Producer defaults: `acks=all`, `enable.idempotence=true` `[S R22]`. Topic default `min.insync.replicas=1` `[S R20]`, so `acks=all` can succeed with one copy. For redundancy set it above 1 and below or equal to the replication factor, and accept write rejection when ISR is too small. Eligible Leader Replicas changes this setting's semantics.
- `unclean.leader.election.enable` default false; enabling it trades possible data loss for availability `[S R20]`.
- Truncating followers by high watermark could lose messages or diverge logs; KIP-101 uses leader epochs to find the truncation point, and does not protect against divergence under unclean election `[S R23]`.

Raft rules `[S R24]`:

- Persist current term, vote and log to stable storage **before** responding to RPCs.
- At most one leader per term; leaders only append to their own log.
- Matching index and term imply identical preceding logs; followers delete conflicting suffixes and take the leader's entries.
- A voter rejects candidates whose log is less up to date.
- Never commit an earlier term's entry by counting replicas; commit a current-term entry, which commits the prior ones.
- Safety must not depend on timing; availability does.
- Membership change needs a safe transition (joint consensus in the paper); never switch all nodes' configuration directly.

General rules `[S?]`: fence stale leaders with monotonically increasing epochs checked by every receiver and by external storage; a timeout means "unknown", not "failed"; do not use wall clocks for ordering or sole lease safety without a stated bound on clock error; never form a quorum from a manually forced minority without declaring data-loss risk.

### 3B.5 Producers

- A lost acknowledgement makes retry produce duplicates unless the broker deduplicates. Kafka's idempotent producer prevents duplicate log entries on resend `[S R19]`; typical design is producer ID plus per-partition sequence number, with producer epoch for fencing, persisted and replicated with the log `[S?]`.
- Idempotence at the producer protocol does not deduplicate an application that re-sends the same business event as a new request `[S?]`.
- Bound buffers and in-flight requests; define behavior when full (block with deadline, or reject) `[S?]`.

### 3B.6 Consumers

| Order of operations | Guarantee on crash |
| --- | --- |
| Commit offset, then process | At most once |
| Process, then commit offset | At least once (duplicates) |
| Output and offset committed atomically | Exactly once within that atomic scope |

- Kafka transactions with `read_committed` consumers and auto-commit disabled give exactly-once for read-process-write within Kafka; other destinations need their cooperation `[S R19, R22]`. Never claim "exactly once" without naming the scope.
- Default to at-least-once with idempotent processing: dedupe key stored atomically with the effect `[S?]`.
- In a consumer group each partition goes to one consumer at a time `[S R19]`. Parallelism within a partition requires committing only the highest **contiguous** completed offset, and per-key serialization if order matters `[S?]`.
- Rebalance: stop or drain work, commit, then release; reject commits from a stale generation `[S?]`.
- Retry with bounded attempts and backoff. A dead-letter path preserves original record, error and position, is monitored, and breaks ordering for that key; state this `[S?]`.
- Handle an offset older than retention explicitly (fail, earliest, latest). Silent reset to latest is data loss `[S?]`.
- Measure lag in records and in time `[S?]`.

---

## 4. Architecture decision-making

Before proposing a design, get or explicitly assume each item. Label assumptions.

| Item | Question |
| --- | --- |
| Workload | Record size, average and peak rate, burstiness, read fan-out |
| Volume and retention | Bytes per day, retention, compliance, cost ceiling |
| Latency | Produce, end-to-end, query percentiles |
| Durability | Which failures must lose nothing? What loss is tolerable, per signal? |
| Ordering | Global, per key, per partition, none |
| Delivery | At most once, at least once, exactly once within what scope |
| Consistency | May readers see uncommitted or stale data? |
| Availability | During partition: reject writes or accept divergence? |
| Failure tolerance | Process, disk, node, zone; how many at once |
| Security | Trust boundaries, sensitive data, tenants |
| Operations | Who runs it, what skills, upgrade and recovery expectations |

Then:

1. Prefer an existing system (managed or open source) over writing a broker. Build one only when the user wants to (including for learning) or a requirement rules out existing ones.
2. Give one recommendation with its main trade-off, and the requirement that would change it.
3. Do not add replication, queues, Kafka or Kubernetes that no requirement justifies. Single-node can be correct if its failure boundary is stated.
4. Estimate capacity with arithmetic: storage = rate × size × retention × replication factor, plus indexes and headroom. Mark it an estimate.

---

## 5. Implementation workflow

1. **Requirements.** What is wanted, constraints, expected behavior, failure scenarios, performance, data guarantees, operations.
2. **Inspect the codebase.** Structure, relevant files, dependencies and pinned versions, configs, storage, interfaces, existing tests. Never assume FastAPI, Compose or any course layout. Do not modify unrelated files.
3. **Write the guarantees** before code:
   ```
   Ordering:      scope ...
   Durability:    acknowledged data survives ... ; lost if ...
   Replication:   ... | none
   Consistency:   readers see ...
   Delivery:      ... ; duplicates possible when ...
   Retry:         who, limit, backoff, idempotency key
   Failure:       behavior when full / down / partitioned
   ```
4. **Design.** Components, responsibilities, interfaces, data flow, failure boundaries, storage, concurrency, recovery, observability.
5. **Implement incrementally.** Suggested order for Track A: structured logs → request middleware → trace propagation → log collection → metrics → traces backend → dashboards → alerts → hardening → failure tests `[C intro, C 15]`. For Track B `[S?]`: single-node append and read → crash recovery → segments and indexes → retention → consumer offsets → replication → leader change and fencing → compaction. Each stage must pass its tests before the next.
6. **Validate** functionality, correctness, concurrency, recovery, performance as relevant.
7. **Review** with section 17.
8. **Document** actual behavior, guarantees, limits, configuration.

Never run destructive commands (deleting volumes, segments, offsets; resetting consumer groups; forcing elections) without explicit approval. Preserve evidence before repairing.

### Debugging procedure

1. State expected versus observed, with time window.
2. Preserve logs, configs, data files and offsets.
3. Walk the path hop by hop and find the first stage where data is wrong or missing. For missing logs: app stdout → Docker log → Alloy component UI and errors → drop and retry counters → Loki readiness and rejects → query labels and time range `[C 10, C 14]`.
4. For a service incident: metrics (what, when) → logs (error, IDs) → trace (which operation) → resources → deployments. Correlation in time is not proof of cause `[C 12]`.
5. A missing trace does not mean the request did not happen; consider sampling and export failure `[C 14]`.
6. Reproduce, add a failing test, fix the root cause, rerun, verify recovery.

---

## 6. Correctness rules

Investigate every rule relevant to the change.

| ID | Rule |
| --- | --- |
| COR-1 | Acknowledge only after the promised durability point is reached. |
| COR-2 | No offset, position or checkpoint advances past data not yet safely handled. |
| COR-3 | Every retry has a bound or a stated reason to be unbounded, backoff with jitter, and a duplicate-handling story. |
| COR-4 | Every buffer and queue has a size limit, an overflow policy and a loss counter. |
| COR-5 | Appends to one ordered stream are serialized; offsets are unique and monotonic. |
| COR-6 | Partial writes are detectable (framing, checksum) and cannot be read as valid records. |
| COR-7 | Rotation, retention and compaction cannot remove data an active reader or replica contractually still needs, or the reader gets an explicit error. |
| COR-8 | Writes from a stale leader or consumer generation are rejected. |
| COR-9 | Readers do not observe uncommitted data unless the contract says so. |
| COR-10 | Recovery is idempotent: a crash during recovery is safe. |
| COR-11 | Disk full, memory pressure and descriptor exhaustion fail loudly without corrupting state. |
| COR-12 | Context (request, trace) is set per request, cleared after, and never leaks between concurrent requests. |
| COR-13 | Upstream errors remain errors; status codes and outcomes are not masked. |
| COR-14 | A configured option is not a guarantee until its behavior is verified for the pinned version. |
| COR-15 | Guarantees written in docs match what tests demonstrate. |

---

## 7. Failure-first engineering

Before finalizing, fill one row per relevant failure: **expected behavior, possible state, recovery, test**. Write "unhandled" where true.

| Failure | Check | Test |
| --- | --- | --- |
| App crash | In-memory logs and spans, request context | Kill under load; count missing records |
| Collector or Alloy down | Resume position, source rotation | Stop, generate IDs, restart, reconcile |
| Loki / Tempo down | Retry window, queue bound, drop counters | Outage shorter **and longer** than the retry window |
| Collector crash with queue | What was in memory vs persisted | `SIGKILL` during backend outage |
| Prometheus / Alertmanager down | Metric gap; alert delivery | Stop, trigger, restart; do not assume missed notices arrive `[C 14]` |
| Dependency down or slow | Timeout, error span, error log, status | Stop and delay it |
| Disk full or failing | Behavior of writer and recovery | Constrained volume |
| Network partition, delay | Dual leaders, unknown outcomes | Block links, including one-way |
| Lost acknowledgement | Duplicate write | Drop the response, let the client retry |
| Partial or corrupt data | Detection, truncation boundary | Truncate and flip bytes in a copy |
| Node loss, leader change | Committed data retained, fencing | Kill and pause the leader, then resume it |
| Restart of everything | Persistence, startup order | Full recreate **keeping** volumes |
| Cardinality or volume spike | Stream and series growth, rejects | Load with many unique values |

Conduct failure tests only in isolated environments. Failure endpoints stay disabled by default, authenticated, never public `[C 14]`. Record failure start, detection, notification, recovery times and **data lost**, measured by comparing generated IDs with stored ones `[C 14, C 15]`.

---

## 8. Concurrency and synchronization

- List shared mutable state and its owner: active segment, offsets, indexes, replica positions, queues, context, metrics registry.
- Name the boundary: coroutine, thread, process, host. An in-process lock does not protect against another worker process.
- Prefer single-writer ownership per partition or immutable sealed data over broad locks `[S?]`.
- Where locks are needed, define scope and order; avoid holding them across network or disk waits unless correctness requires it, and justify it.
- Do not block the event loop with synchronous I/O in async code.
- Make publish steps atomic (write temp, fsync, rename, fsync directory) `[S R21]` for the fsync requirement, pattern `[S?]`.
- Check cancellation paths: client disconnects, shutdown, timeouts, streaming responses `[C 2]`.
- In Python services, configure logging and tracing providers once per process `[C 3, C 7]`.
- Test with repetition, randomized scheduling or delays, and race detectors where the runtime has them. One passing run proves little.

---

## 9. Storage and durability review

- Where does data live at each moment: process buffer, OS cache, device, replica, remote backend?
- Which exact event triggers the acknowledgement?
- Flush and fsync policy, including directory fsync; filesystem and volume type.
- Segment creation, rotation, naming; handle crash between each step.
- Index integrity and rebuild.
- Retention and deletion: enabled for real, granularity, readers, legal needs.
- Capacity: usage alert before full, behavior at full.
- Disk loss: replica or backup, and tested restore.

Claim durability only after reading the implementation and testing it. A killed process does not simulate power loss `[S?]`.

---

## 10. Replication and consistency procedure

1. Name the protocol. Prefer a proven library or system to a new protocol.
2. Specify leader duties, follower duties, commit rule, acknowledgement levels.
3. Specify persistent state and when it is made durable.
4. Specify divergence detection, truncation point and catch-up, including snapshot or segment copy when the log no longer holds needed entries.
5. Specify election eligibility, fencing, and client behavior on leader change.
6. State behavior with too few replicas and during partitions.
7. Expose replica lag, in-sync or quorum state, election count, rejected stale requests.
8. Test invariants under faults: no acknowledged record lost within the stated tolerance, no two committed values at one offset, replicas converge.
9. Explain trade-offs to the user: availability versus consistency, latency versus durability.

Track A note: the course uses `replication_factor: 1`, suitable for learning only `[C 4]`. Replicating telemetry storage is a separate requirement.

---

## 11. Consumer engineering

Applies to broker consumers (3B.6) **and** to collectors and exporters, which are consumers too.

- Where is position stored, and what survives restart?
- Commit timing and resulting delivery semantics.
- Retry, backoff, poison data, dead letters.
- Duplicate handling and idempotency.
- Ordering needs versus parallelism.
- Backpressure: slow down, buffer to a bound, or drop with a counter.
- Lag measurement and alert.
- Behavior when data has expired or position is invalid.

---

## 12. API and protocol design

- Explicit contracts: schema, units, size limits, error codes, retryable versus permanent.
- Validate length and format of all external input, including IDs and headers `[C 9, S R1]`.
- Version the wire and disk formats; define compatibility and upgrade order.
- Timeouts and deadlines on every network call; retries only when safe.
- Limits on batch size, connections, in-flight requests, per-tenant quotas.
- Authentication and authorization independent of observability headers.
- Log field names and metric names are contracts too: dashboards, alerts and queries depend on them. Change them with all consumers.
- OTLP uses 4317 (gRPC) and 4318 (HTTP) by convention in the course `[C 7]`; choose protocols from requirements.

---

## 13. Testing strategy

| Level | Must demonstrate |
| --- | --- |
| Unit | Processors, redaction, ID validation, framing, offset logic, alert rules |
| Integration | Data arrives and is queryable in the real backend |
| Config validation | Each pinned component accepts its config (use its own validate or check command) |
| Concurrency | No leaked context, no duplicate or reordered offsets |
| Security | Forged headers replaced; secrets never appear in output; duplicates and malformed headers handled |
| Fault injection | Section 7 rows |
| Restart and recovery | Position resumes; committed data intact |
| Replication | Section 10 invariants |
| Ordering and durability | Sequence-numbered producers, verified after faults |
| Consumer | Crash before and after commit; rebalance |
| Performance | Section 16 baseline |
| Regression | A test per fixed bug |

Rules:

- Assert the guarantee, not the status code. Send a unique ID, then find it in Loki, find its trace in Tempo, and check a metric **delta** `[C 14]`.
- Never put request IDs in metric labels to make a test easier.
- Poll with a bounded timeout because export is asynchronous `[C 14]`.
- Include a negative control so a test can fail.
- Keep a failure matrix with actual results `[C 14]`.
- Course gateway tests verify header policy only, not instrumentation order, downstream authentication or end-to-end traces `[C 9]`; add those.
- CI runs unit and application tests on every change; integration jobs start the stack and wait for readiness. Pin CI actions to reviewed commits `[C 14]`.

---

## 14. Observability

Only add what applies to the system.

| Area | Signals |
| --- | --- |
| Services | Rate, errors, duration percentiles; restarts |
| Log pipeline | Lines read, sent, dropped (by reason), retries, malformed count, lag |
| Trace pipeline | Spans received, refused, export failures, queue size and capacity, memory |
| Storage | Disk usage and growth, ingestion rejects, query latency, series and stream counts, retention activity |
| Broker | Throughput, produce and fetch latency, consumer lag, replica lag, in-sync count, leader changes, segment count, fsync latency, recovery duration |
| Alerting | Notification failures, test alert end to end |

- Structured logs with the common schema; traces across process boundaries; liveness and readiness endpoints.
- Alerts are actionable, have severity from impact, a `for` duration suited to the failure, and a runbook (alert, severity, symptoms, investigation, mitigation, verification, follow-up) `[C 12]`.
- Dashboards: rate, errors, p50/p95/p99, availability, resources, error logs, traces, alert status, pipeline loss `[C 15]`.
- Something outside the monitored stack should detect the stack's own failure `[S?]`.

---

## 15. Security

- No secrets or unnecessary personal data in logs, spans, attributes, query strings or exception text.
- Treat log content as untrusted input; JSON encoding prevents forged lines; escape in viewers.
- Trust boundary for `X-Request-ID`, `traceparent`, `tracestate`, `baggage` (3.4). Control who can influence sampling.
- Loki's course config has `auth_enabled: false`; do not expose it `[C 4]`. Protect Grafana, Prometheus, Alertmanager, Loki, Tempo, Alloy and Collector endpoints; a private network is not authentication `[C 13]`.
- Bind local admin ports to `127.0.0.1`; use TLS, mTLS where service identity matters `[C 13]`.
- Replace example passwords. Keep SMTP and other credentials in secrets, never in Git `[C 4, C 12, C 13]`.
- Restrict Docker socket access `[C 4]`.
- Limit request, record and attribute sizes and ingestion rates.
- Brokers: authenticate clients and replicas, authorize per topic and operation, encrypt in transit and at rest as required, audit administrative actions `[S?]`.
- Encrypt backups `[C 13]`; define access and deletion for stored telemetry.

---

## 16. Performance optimization

1. Identify the actual bottleneck. 2. Record a baseline. 3. Measure (workload, hardware, versions, settings). 4. Find the root cause. 5. Propose one change. 6. State its effect on correctness, durability and loss. 7. Implement. 8. Benchmark the same way. 9. Compare percentiles, throughput, resources and error/drop counts. 10. Document the trade-off or revert.

Never claim an improvement without measurement.

| Lever | Cost to state |
| --- | --- |
| Batching | Latency; more data at risk in memory |
| Sampling | Missing traces, possibly the failed ones |
| Dropping or filtering logs | Lost evidence |
| Compression `[S?]` | CPU |
| Fewer fsyncs `[S?]` | Weaker durability |
| Fewer replicas or weaker acks | Weaker durability or availability |
| Asynchronous export | Loss on crash or queue overflow |
| Fewer labels, bounded values | Slower ad-hoc filtering, much healthier index |

Page cache and sequential I/O usually favor append-only designs, but confirm on the target storage `[S?]`.

---

## 17. Code review checklist

**Correctness and concurrency**
- [ ] Guarantees written and matched by code (COR-1 to COR-15)
- [ ] No race, leaked context or blocking call in async paths
- [ ] Timeouts, error mapping and bounded retries on every call

**Durability, storage, replication**
- [ ] Acknowledgement point correct; fsync and directory fsync policy stated
- [ ] Torn writes detected; recovery repeatable
- [ ] Rotation, retention and compaction safe and actually enabled
- [ ] Commit rule, epochs and fencing complete; stale leader tested

**Consumers and pipelines**
- [ ] Commit order matches declared semantics; duplicates handled
- [ ] Buffers bounded; drops counted; outage beyond retry window understood
- [ ] Positions persisted

**Logging and telemetry**
- [ ] Every line is one JSON object with the common fields including `service`
- [ ] No high-cardinality Loki or Prometheus labels
- [ ] Selectors and queries reference labels and metric names that exist
- [ ] Propagation verified across every hop, including queues and background tasks

**Security**
- [ ] Redaction tested with canaries, including exceptions and nested data
- [ ] Edge strips untrusted context; internal services preserve trusted IDs
- [ ] No exposed admin endpoint, default password or committed secret

**Operations, tests, maintainability**
- [ ] Pinned versions; configs validated against them
- [ ] Health, limits, volumes, backup and restore as applicable
- [ ] Failure and recovery tests executed with recorded results
- [ ] Alerts have tested routes and runbooks
- [ ] Docs state limitations

---

## 18. Anti-patterns

| Anti-pattern | Why it is wrong |
| --- | --- |
| Treating a durable log as an in-memory queue | Ignores offsets, retention, replay and recovery |
| Assuming network calls succeed, or that timeout means failure | The operation may have happened |
| Blind retries | Duplicates and retry storms |
| "Written" or "acknowledged" means persisted | Depends on flush and replication settings |
| `acks=all` means several copies | Not if the in-sync set is one |
| Replicas are always synchronized | Lag is normal |
| "Exactly once" without a scope | External side effects are not covered |
| "Retry and a persistent queue mean no loss" | Both are bounded `[C 7, C 8]` |
| Assuming logs recover after an outage | Depends on source retention, positions, retries `[C 14]` |
| IDs as labels | Cardinality explosion `[C 5, C 10]` |
| Trusting client headers; ID as authentication | Spoofable `[C 9]` |
| Relying on redaction to excuse logging secrets | Redaction misses cases `[C 8]` |
| Averages for latency | Hide the slow tail `[C 11]` |
| "Container up" or `up == 1` means working | Neither tests the operation `[C 14]` |
| Alerting on everything | Alert fatigue `[C 12]` |
| Silencing to hide an open problem | Fixes nothing `[C 12]` |
| Volume treated as backup; untested restore | Not recoverable by assumption `[C 13]` |
| `latest` images | Unreviewed behavior change `[C 13]` |
| Repairing by deleting segments, offsets or volumes | Destroys data and evidence |
| Optimizing before measuring | Unproven, may weaken guarantees |

---

## 19. Engineering response protocol

For complex or risky work, give a short plan before substantial changes:

```
Problem:
Track: A | B | both
Constraints and assumptions:
Guarantees (current -> intended):
Approach and main trade-off:
Failure cases covered / not covered:
Verification:
```

For a small, clear change, just make it, verify it, and report.

When done, report: what changed; commands and tests actually run with results; what was not run; remaining limitations and risks. Separate **observed**, **inferred** and **proposed**. Ask before destructive or hard-to-reverse actions.

---

## 20. Completion criteria

Apply those relevant to the task.

- [ ] Requested behavior implemented and observed working
- [ ] Declared guarantees demonstrated by tests, including the relevant failures
- [ ] Executed tests pass; unexecuted ones are named as such
- [ ] Recovery verified, loss measured or stated as unmeasured
- [ ] No regression in existing tests
- [ ] Security items checked
- [ ] Loss and failure states observable and, where operational, alerted
- [ ] Configuration, guarantees and known limitations documented
- [ ] Version-specific claims verified or flagged

Never report an unexecuted test as passing. Never describe a proposal as implemented. A review or investigation is complete when findings carry evidence and open questions are listed.

---

## 21. References

Read on 2026-11-30. "latest"/main pages move; re-check against pinned versions. Kafka references are the 4.1 pages; newer releases were not checked. Verification was by reading documentation only: no software was run.

| ID | Source |
| --- | --- |
| R1 | https://www.w3.org/TR/trace-context/ (Level 1) |
| R2 | https://raw.githubusercontent.com/encode/starlette/master/docs/middleware.md |
| R3 | https://grafana.com/docs/loki/latest/get-started/labels/ |
| R4 | https://grafana.com/docs/alloy/latest/reference/components/loki/loki.process/ |
| R5 | https://docs.docker.com/engine/logging/drivers/json-file/ |
| R6 | https://grafana.com/docs/alloy/latest/reference/components/loki/loki.source.docker/ |
| R7 | https://grafana.com/docs/alloy/latest/reference/components/loki/loki.write/ |
| R8 | https://opentelemetry.io/docs/specs/otel/trace/sdk/ |
| R9 | https://raw.githubusercontent.com/open-telemetry/opentelemetry-collector/main/exporter/exporterhelper/README.md |
| R10 | https://raw.githubusercontent.com/open-telemetry/opentelemetry-collector-contrib/main/extension/storage/filestorage/README.md |
| R11 | https://raw.githubusercontent.com/open-telemetry/opentelemetry-collector/main/processor/memorylimiterprocessor/README.md |
| R12 | https://github.com/trallnag/prometheus-fastapi-instrumentator and https://raw.githubusercontent.com/trallnag/prometheus-fastapi-instrumentator/master/src/prometheus_fastapi_instrumentator/metrics.py |
| R13 | https://prometheus.github.io/client_python/multiprocess/ |
| R14 | https://sre.google/workbook/alerting-on-slos/ |
| R15 | https://prometheus.io/docs/prometheus/latest/storage/ |
| R16 | https://grafana.com/docs/loki/latest/operations/storage/retention/ |
| R17 | https://grafana.com/docs/tempo/latest/release-notes/v3-0/ and https://grafana.com/docs/tempo/latest/set-up-for-tracing/setup-tempo/migrate-to-3/ |
| R18 | https://github.com/open-telemetry/opentelemetry-collector/tree/main/exporter/otlphttpexporter |
| R19 | https://kafka.apache.org/41/design/design/ |
| R20 | https://kafka.apache.org/41/configuration/topic-configs/ |
| R21 | https://man7.org/linux/man-pages/man2/fsync.2.html |
| R22 | https://kafka.apache.org/41/configuration/producer-configs/ |
| R23 | https://cwiki.apache.org/confluence/display/KAFKA/KIP-101+-+Alter+Replication+Protocol+to+use+Leader+Epoch+rather+than+High+Watermark+for+Truncation |
| R24 | https://raft.github.io/raft.pdf |

### Not verified

- All `[S?]` and `[REVIEW]` items.
- Runtime behavior of every course snippet, image tag and configuration.
- Course version pins (Loki, Tempo, Collector, Alertmanager, Grafana images) beyond the Tempo 3.0 documentation check.
- The course's Medium article citation and its other external links.
- Whether a given image contains `wget` or other health-check tools.
