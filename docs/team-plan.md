# Wave 2 team plan

Read `docs/build-brief.md` first (working rules still apply; this file adds ownership and new contracts).

## Ownership (exclusive: nobody edits another role's paths)

| Role | Owns | Does |
| --- | --- | --- |
| **Lead** (coordinator) | `logsphere/contracts/**`, `logsphere/common/**`, `logsphere/runtime.py`, `logsphere/__main__.py`, `pyproject.toml`, `uv.lock`, `README.md`, `docs/**`, `scripts/**`, `tests/common/**`, `tests/runtime/**`, `tests/e2e/**`, `tests/review/**` | Integration, wiring new services, final verification |
| **A. Frontend** | `web/**` | Customer dashboard |
| **B. Alerting** | `logsphere/alerting/**`, `logsphere/notifications/**`, `tests/alerting/**`, `tests/notifications/**` | Alert rules API, evaluator, notification delivery |
| **C. Control plane** | `logsphere/control_plane/**`, `logsphere/migrations/**`, `alembic.ini`, `tests/control_plane/**` | SMTP mail transport adapter, migrations, MFA, management API tokens, email verification |
| **D. Usage and data plane** | `logsphere/usage/**`, `logsphere/processing/**`, `tests/usage/**`, `tests/processing/**` | Usage metering and API, worker integration |
| **E. Infrastructure** | `deploy/**`, `.github/**`, `logsphere/broker/**`, `logsphere/storage/**`, `logsphere/ratelimit/**`, `tests/broker/**`, `tests/storage/**`, `tests/ratelimit/**`, `tests/integration/**` | Container stack, CI, backups, load tests, real-service verification and adapter fixes |
| **F. Ingestion and SDKs** | `logsphere/ingestion/**`, `sdks/**`, `tests/ingestion/**`, `tests/sdk/**` | OTLP log ingestion, Node.js SDK |

`logsphere/query/**` and `tests/query/**` have no owner in this wave: the Lead only mounts the usage router there.
If you need a change in a path you do not own, do NOT make it: work around it, and describe the change precisely
in your report (file, symbol, reason). The Lead applies or routes it.

## New shared pieces (already written by the Lead)

- `logsphere.contracts.ports.UsageRecorder` and `NotificationSender` protocols.
- New settings in `logsphere/common/config.py`: SMTP, alerting, usage.
- `logsphere.common.smtp.SmtpTransport`: tested stdlib SMTP sender (STARTTLS, header-injection safe, timeouts).
  Both C (control-plane mailer) and B (email notifications) use it.
- Tables: alerting and usage declare tables with `from logsphere.control_plane.tables import Base`.
  **C must keep exporting `Base` unchanged.** New tables use string foreign keys such as `"projects.id"`.
  The Lead lists table modules for `create_all` and for migrations in `logsphere/common/orm.py` (`TABLE_MODULES`).

## HTTP contracts the new parts must follow

All user APIs use `Authorization: Bearer <user access token>` issued by the control plane and are authorized through
`ProjectAuthorizer` (returns `AccessContext` with the role). Errors use the common error shape.
Role rules: viewer reads; member reads and acknowledges; admin and owner create, change and delete.
Outsiders and unknown ids get the same 404. Ingestion keys are rejected (401).

**Alerting service** (port 8003, `logsphere.alerting.main.create_app(settings, *, authorizer, store, directory, ...)`):
`POST|GET /v1/projects/{id}/alerts`, `PATCH|DELETE /v1/alerts/{id}`, `GET /v1/alerts/{id}/history`,
`POST|GET /v1/projects/{id}/destinations`, `DELETE /v1/destinations/{id}`, `POST /v1/destinations/{id}/test`.
Rule JSON: `{"name","enabled","window_seconds","condition":{"field","operator","value"},
"threshold":{"operator":"greater_than","value":N},"severity":"warning|critical","cooldown_seconds",
"destination_ids":[...]}`; extra rule kind `{"kind":"no_logs","service":"..."}` for "service stopped sending".
Destination JSON: `{"type":"email","name","config":{"to":[...]}}` or `{"type":"webhook","name","config":{"url","secret"}}`;
secrets are write-only and never returned. States: NORMAL, PENDING, FIRING, RESOLVED.

**Usage API** (router mounted by the Lead in the query service): `GET /v1/projects/{id}/usage?from=&to=&interval=day`
returns `{"data":[{"period_start","events","bytes"}],"totals":{"events","bytes"},"plan":{"retention_days",...}}`.

**Dashboard dev proxy** (frontend): `/control/*` -> `127.0.0.1:8000`, `/query/*` -> `8002`, `/alerts/*` -> `8003`;
the prefix is stripped. The browser never sees an ingestion key after its one-time display.
