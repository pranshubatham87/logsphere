# LogSphere

Multi-tenant log ingestion, search and alerting, built from [project-info.txt](project-info.txt) with the rules in
[distributed_log_skills.md](distributed_log_skills.md). Backend: Python 3.12 and FastAPI. Dashboard: React.

**Status:** all seven roadmap phases have a first implementation. The code is tested on one machine. It has not
run in production, has no measured throughput numbers, and has known gaps: see [What is not done](#what-is-not-done).

## Architecture

```
SDK / OTLP / HTTP -> ingestion -> broker -> worker -> log store <- query API <- dashboard (web/)
                          |                  |  |                    ^
                          |                  |  +-> usage counters   |
                          +-- metadata database (control plane) -----+
worker also runs: alert evaluator -> notification outbox -> email / webhook
```

| Process | Port | Code | Does |
| --- | --- | --- | --- |
| `control-plane` | 8000 | `logsphere/control_plane` | Accounts, MFA, organizations, roles, projects, ingestion keys, personal access tokens, mappings, retention, audit |
| `ingestion` | 8001 | `logsphere/ingestion` | Native JSON and OpenTelemetry (OTLP/HTTP) log ingestion; `202` only after a durable broker write |
| `query` | 8002 | `logsphere/query`, `logsphere/usage` | Search, fields, aggregates, usage API |
| `alerting` | 8003 | `logsphere/alerting` | Alert rules, destinations, history |
| `worker` | none | `logsphere/processing`, `alerting`, `notifications`, `runtime.py` | Normalize, redact, store, count usage; delete projects; purge expired data; evaluate alerts; deliver notifications |

SDKs: Python (`sdks/python`) and Node.js (`sdks/nodejs`, no dependencies). Dashboard: `web/`.

| Dependency | Local default | Production adapter | Verified against a real server |
| --- | --- | --- | --- |
| Metadata | SQLite | PostgreSQL 16 | `tests/control_plane/test_database.py` only; most control-plane, alerting, usage and migration code has not run on it |
| Broker | SQLite broker | Kafka | Apache Kafka 3.9.1, single node. Not Redpanda, not multi-broker, not TLS/SASL |
| Log store | SQLite | ClickHouse | ClickHouse 25.8.9, single node: the full storage conformance suite |
| Rate limits | in memory | Redis | Redis 7.4 and 8.2, single node |

## Run it locally (PowerShell)

```powershell
uv sync --all-extras
$env:LOGSPHERE_ENV = "development"
$env:LOGSPHERE_SECRET_KEY = -join ((48..57 + 97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
uv run --no-sync python -m logsphere init-db
```

Start each service in its own terminal, with the same two environment variables:

```powershell
uv run --no-sync python -m logsphere control-plane
uv run --no-sync python -m logsphere ingestion
uv run --no-sync python -m logsphere query
uv run --no-sync python -m logsphere alerting
uv run --no-sync python -m logsphere worker
```

Then `uv run --no-sync python scripts/demo.py`. For the dashboard see [web/README.md](web/README.md).
Container stack, monitoring, backups and load test: [deploy/README.md](deploy/README.md).
Database migrations: [logsphere/migrations/MIGRATIONS.md](logsphere/migrations/MIGRATIONS.md).

## Configuration

Environment variables with the `LOGSPHERE_` prefix; all settings are in
[config.py](logsphere/common/config.py). The default environment is `production`: it refuses an in-memory rate
limiter, refuses SQLite unless `LOGSPHERE_ALLOW_SINGLE_NODE=true`, and refuses short secrets. Set
`LOGSPHERE_PUBLIC_BASE_URL` (the dashboard URL) when SMTP is configured, or password reset and invitation
links cannot be built.

## Tests

```powershell
uv run --no-sync pytest tests -q        # about 7 minutes
cd web; npm test; cd ..                 # dashboard
cd sdks/nodejs; node --test test/*.test.js; cd ../..
```

| Folder | Covers |
| --- | --- |
| `tests/<component>` | Each component, including concurrency and crash cases |
| `tests/e2e`, `tests/e2e2` | Real processes: customer journey, isolation, failures, alerts, usage, tokens, MFA, Node SDK |
| `tests/review`, `tests/review2` | Regressions for defects found by the two adversarial reviews |
| `tests/integration` | Real Redis, PostgreSQL, ClickHouse, Kafka; skipped unless their `LOGSPHERE_TEST_*_URL` variables are set |

## Guarantees

| Area | Guarantee | Limit |
| --- | --- | --- |
| Acknowledgement | `202` only after a durable broker write | One disk with the SQLite broker; power loss untested |
| Delivery | At least once to the store; one visible row per event id | A `503` or timeout has an unknown outcome: resend with the same `Idempotency-Key` |
| SDKs | At least once while the process lives and within the retry budget | In-memory queue: a crash loses queued events |
| Isolation | Tenant and project come only from the credential | No PostgreSQL row-level security |
| Redaction | Applied before storage | Pattern and key-name based; it will miss some secrets |
| Usage | Each batch counted once | Resending the same events under a new batch id is counted again |
| Alerts | One state change per rule, at-least-once notifications | A processing backlog longer than the evaluation delay can resolve a rule early |
| Deletion | Ingestion blocked at once; rows removed after the grace period | Broker backlog and dead letters are not purged per project |

## Operating notes

- **Watch** `logsphere_processing_failures_total{kind="unknown_project"}` and `{kind="mapping_not_found"}`:
  the worker blocks that partition instead of discarding data.
- **Deleting log data runs `VACUUM`** on the SQLite store, which needs free disk and delays writes.
- **Changing `LOGSPHERE_SECRET_KEY`** invalidates every key, session, MFA secret, token and stored webhook secret.
- **Behind a reverse proxy**, set uvicorn's `FORWARDED_ALLOW_IPS`, block `/metrics` from the public side, and send
  the CSP and security headers listed in `web/README.md`. The proxy should also limit slow request bodies.
- **Existing databases** made before migrations existed need `alembic stamp 0001`, then `upgrade head`.

## Known test flakiness

`tests/ingestion/test_ingestion_api.py::test_end_to_end_with_the_sqlite_broker` and
`tests/control_plane/test_identity.py::test_register_login_me_and_nothing_secret_is_stored` each failed once in a
full or overlapping run and could not be reproduced. Their causes are unknown.

## What is not done

- Load and latency numbers, multi-node or high-availability setups, and the full compose stack has never been brought up.
- The dashboard has only been tested against mocked responses, never in a real browser.
- No real SMTP server, OpenTelemetry collector, Redpanda, secured Kafka, Redis Cluster or ClickHouse cluster was tried.
- No row-level security, backup encryption or off-host backups, usage billing, or plan changes through an API.
- Workflows in `.github/` have not run on GitHub.
