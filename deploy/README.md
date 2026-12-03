# LogSphere deployment

```
cd deploy
cp .env.example .env            # replace every CHANGE_ME (URL-safe passwords)
docker compose --env-file .env build          # podman compose works too
docker compose --env-file .env up -d          # add --profile monitoring for Prometheus/Alertmanager/Grafana
```

What you get: the LogSphere processes (control-plane :8000, ingestion :8001, query :8002, alerting :8003, worker with
metrics on :9100), an nginx edge proxy (:8080) plus PostgreSQL 16, Redis 7.4, Apache Kafka 3.9 (single-node KRaft) and ClickHouse 25.8.
Every image is pinned to an exact version. Data stores live on an internal-only network; only the three API
ports (and Prometheus/Grafana with the monitoring profile) are published, bound to 127.0.0.1. Put a TLS reverse
proxy in front and block `/metrics` there: the apps serve it unauthenticated.
Secrets exist only in `.env` (git-ignored; never commit it) and are passed as environment variables.

## Honest limits

- One node of everything: no replication, no failover. Kafka topics use replication factor 1 because there is one
  broker; on a cluster use 3 and `min.insync.replicas=2` (see the header of `logsphere/broker/kafka.py`).
- Traffic to Kafka, PostgreSQL, Redis and ClickHouse is plaintext inside the private network. The Kafka adapter
  supports TLS and SASL (`LOGSPHERE_KAFKA_SECURITY_PROTOCOL`, `..._SASL_*`, `..._SSL_CAFILE`) but this compose file
  does not configure a secured listener.
- The compose file was not started end to end in the environment where it was written (no compose provider was
  installed). Its parts were verified separately; see the report in the task hand-off, and run
  `python deploy/check_compose.py` for the static policy checks.

## Monitoring (`--profile monitoring`)

`monitoring/prometheus.yml` scrapes the four processes and node-exporter; `monitoring/rules/logsphere.yml` holds
17 alerts (process down, not ready, consumer lag, dead letters, 5xx ratio, latency, disk, memory). Rules are
unit-tested: `promtool test rules monitoring/tests/rules_test.yml`. Alertmanager routes critical alerts to a
shorter-repeat receiver; both receivers use `ALERT_WEBHOOK_URL`. Grafana provisions the "LogSphere platform"
dashboard and a Prometheus datasource. Disk alerts need node-exporter, which sees the container VM's disks.

## Backups (`backup/`)

- `backup-postgres.sh` / `restore-postgres.sh`: `pg_dump` custom format, SHA-256 checked, restore into a new database
  (overwrite needs `CONFIRM_OVERWRITE`).
- `backup-clickhouse.sh` / `restore-clickhouse.sh`: schema plus Native-format rows; restore into a new table.
  Full export each time; for large data sets use ClickHouse `BACKUP ... TO S3(...)` instead.
- `restore-test.sh postgres|clickhouse`: starts a throwaway container, seeds data, backs up, restores and compares.
- Backups are not encrypted and are not copied off the host: do both. Kafka data is not backed up (the broker is a
  buffer; the durable copies are ClickHouse and, until processed, Kafka's own log).

## Load test (`loadtest/loadtest.py`)

`python deploy/loadtest/loadtest.py --url http://127.0.0.1:8001 --key "$KEY" --duration 30 --concurrency 16`
(closed loop) or `--rate 200` (open loop, latency measured from the scheduled send time). It reports accepted
events per second and p50/p90/p95/p99/p99.9/max latency of accepted requests, and says what it does not measure.

## Edge proxy, mail and forwarded headers

- `proxy` (nginx-unprivileged 1.27.5, read-only, non-root) serves `web/dist` (run `cd web && npm ci && npm run build`
  first) and proxies `/control`, `/query`, `/alerts` with the prefix stripped, as `web/vite.config.ts` does. It
  sends CSP (with `frame-ancestors 'none'`), `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options` and
  Permissions-Policy, returns 404 for `/metrics` and API docs on every prefix, and replaces any client-supplied
  `X-Forwarded-For`. It speaks HTTP only: terminate TLS in front of it and set `X-Forwarded-Proto` there.
  Ingestion is not behind it; publish `:8001` through your own TLS endpoint.
- `FORWARDED_ALLOW_IPS` (default `172.28.10.2`, the proxy's fixed address on the `edge` network) is the only
  source uvicorn believes X-Forwarded-* from. Never set `*` on a network clients can reach: per-IP limits would be
  spoofable.
- Networks: `backend` is internal and holds all data stores; `edge` has a route out and carries the published
  ports (alerting needs it for "test notification"); `egress` has a route out and carries only the worker, so
  webhooks and SMTP can be delivered without exposing a data store.
- Mail: set `LOGSPHERE_SMTP_*` and `LOGSPHERE_PUBLIC_BASE_URL` in `.env`. With an empty SMTP host no mail is sent.
  `LOGSPHERE_REQUIRE_MFA_FOR_ADMINS` and `LOGSPHERE_REQUIRE_EMAIL_VERIFICATION` default to false.
