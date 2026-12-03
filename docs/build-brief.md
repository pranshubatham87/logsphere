# LogSphere build brief (applies to every worker)

## Read first
1. `project-info.txt`: the product blueprint. Read the sections relevant to your area.
2. `distributed_log_skills.md`: engineering rules, especially sections 2, 5-9, 11-13, 15, 17 and 3.9.
3. `logsphere/contracts/*.py` and `logsphere/common/*.py`: already written and tested. Port docstrings are binding.
   `tests/common/test_foundation.py` shows the testing style.

## Working rules
- Edit only the paths you own. Never edit `logsphere/contracts`, `logsphere/common`, `pyproject.toml`,
  another worker's files, `project-info.txt` or `distributed_log_skills.md`. Other workers are writing
  in parallel, so do not import their modules; use the ports plus your own test fakes.
  If a shared file is wrong or lacks something, work around it and report it.
- FastAPI for APIs. Python 3.12. Do not add dependencies; if one is truly needed, report it.
- Run tests with `uv run --no-sync pytest <your test dir> -q`. Never run `uv sync` or `pip install`.
  The machine has very little free RAM: run only your own tests, one pytest process at a time,
  and leave no servers or background processes running.
- Write tests together with the code.
- While a test run is in progress, change nothing. Run the code as written, read all failures,
  find the ROOT CAUSE of each, then fix, then run again. Never weaken an assertion, add a sleep,
  retry or skip just to get a pass. Keep a list: symptom, root cause, fix.
- Tests must assert real guarantees and include negative cases, concurrency (asyncio.gather, threads,
  or two processes/instances sharing one database file), crash/restart where state is persisted,
  and tenant isolation where data is involved. Use temporary directories.
- No blocking I/O on the event loop (use asyncio.to_thread or a dedicated thread). Bound every queue,
  buffer, retry and page. Timeouts on every network call. No secrets, tokens or customer data in logs,
  errors or metric labels. Metric labels must be bounded.
- Never claim something works that you did not run. Real PostgreSQL, Redis, Kafka and ClickHouse are
  not available. Adapters for them must be written carefully, unit tested against fakes where possible,
  have integration tests skipped unless `LOGSPHERE_TEST_<NAME>_URL` is set, and be reported as unverified.

## Fixed public interfaces (the integrator imports exactly these)

```
logsphere.control_plane.db          Database(url); await .create_schema(); await .close()
logsphere.control_plane.providers   SqlKeyVerifier(db, settings), SqlProjectAuthorizer(db, settings),
                                    SqlMappingProvider(db), SqlProjectDirectory(db)
logsphere.control_plane.deletion    DeletionWorker(db, log_store, *, grace_seconds); await .run_once() -> int
logsphere.control_plane.main        create_app(settings, *, database=None, log_store=None) -> FastAPI

logsphere.broker                    create_broker(settings) -> Broker
logsphere.broker.sqlite             SqliteBroker(path, *, partitions, max_backlog, lease_seconds)
logsphere.broker.kafka              KafkaBroker(...)
logsphere.ratelimit                 create_rate_limiter(settings) -> RateLimiter
logsphere.ratelimit.memory          MemoryRateLimiter()
logsphere.ratelimit.redis           RedisRateLimiter(...)
logsphere.ingestion.main            create_app(settings, *, key_verifier, broker, rate_limiter) -> FastAPI

logsphere.storage                   create_log_store(settings) -> LogStore
logsphere.storage.sqlite            SqliteLogStore(path)
logsphere.storage.clickhouse        ClickHouseLogStore(...)
logsphere.processing.worker         ProcessingWorker(*, broker, store, mappings, directory, consumer_id,
                                    max_messages=..., max_attempts=...)
                                    await .run_once(wait_seconds=0.0) -> int  (messages finished)
                                    await .run_forever(stop: asyncio.Event)

logsphere.query.main                create_app(settings, *, authorizer, store) -> FastAPI
logsphere_sdk (sdks/python)         LogSphereClient(...), LogSphereHandler(logging.Handler)
```
Constructors for SQLite/in-memory classes must be synchronous and usable at once (lazy init is fine).
Each `create_app` calls `logsphere.common.http.install_common(app, service=..., max_body_bytes=settings.max_request_bytes)`
and registers readiness checks in `app.state.readiness_checks`. Apps receive dependencies from the caller
and do not close what they did not create.

## Ingestion protocol (ingestion API and SDK must both follow it)

`POST /v1/ingest/logs`, `Authorization: Bearer <ingestion key>`, optional `Idempotency-Key`
(matches EVENT_ID_PATTERN).

Body: `{"environment": "production", "project": "<uuid, optional>", "events": [ {...}, ... ]}`

- Events are free-form JSON objects (custom field names are allowed; mapping happens later).
  An optional `event_id` per event must match EVENT_ID_PATTERN.
- Validation is all-or-nothing: if any event is invalid, nothing is accepted; 422 lists indexes and reasons.
- `project`, if present, must equal the key's project, otherwise 403. Tenant and project always come from the key.
- event_id: the client's if given; else derived deterministically (uuid5) from project id,
  Idempotency-Key and index; else random. batch_id is likewise deterministic when the key is given.
- Success only after durable publish: 202
  `{"accepted": true, "batch_id": "...", "accepted_count": N, "rejected_count": 0}`
- Errors use the common error shape. 400 bad structure/JSON, 401, 403, 413, 422, 429 + Retry-After, 503.
- Broker message: key `"<tenant_id>:<project_id>"`, value `EventEnvelope.model_dump_json()` encoded UTF-8.

## Access tokens
Ingestion keys look like `ls_ingest_<prefix>_<secret>`. Only the control plane parses them.
User tokens never start with `ls_ingest_` and ingestion keys are rejected by every user API.

## Final report (return this)
Files created; guarantees provided and their limits; exact test command and the real result;
bugs found with root causes; what is unverified or not implemented; any change you need in shared files.
