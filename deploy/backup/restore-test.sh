#!/usr/bin/env bash
# Proves a backup can be restored: starts a DISPOSABLE container, seeds data, backs it up with
# the real backup script, restores into a second database/table and compares contents.
#   ./restore-test.sh postgres | clickhouse
# Containers are labelled logsphere-verify and removed on exit. Nothing else is touched.
. "$(dirname "$0")/common.sh"

here=$(cd "$(dirname "$0")" && pwd)
kind=${1:-}
suffix=$$
work=$(mktemp -d)
name=
cleanup() { [ -n "$name" ] && "$CONTAINER_CLI" rm -f "$name" >/dev/null 2>&1; rm -rf "$work"; }
trap cleanup EXIT

wait_for() { # <seconds> <command...>
  local limit=$1; shift
  for _ in $(seq 1 "$limit"); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done
  die "timed out waiting for: $*"
}

case $kind in
postgres)
  name=logsphere-verify-pgbackup-$suffix
  "$CONTAINER_CLI" run -d --name "$name" --label logsphere-verify=1 --memory 256m \
    -e POSTGRES_USER=bk -e POSTGRES_PASSWORD=bk-test-only -e POSTGRES_DB=app \
    docker.io/library/postgres:16.10-alpine -c shared_buffers=32MB >/dev/null
  wait_for 30 in_container "$name" pg_isready -U bk -d app -h 127.0.0.1
  sleep 3
  in_container "$name" psql -U bk -d app -v ON_ERROR_STOP=1 -q <<'SQL'
CREATE TABLE projects (id serial PRIMARY KEY, name text NOT NULL, meta jsonb, created timestamptz DEFAULT now());
INSERT INTO projects (name, meta) SELECT 'p' || g, jsonb_build_object('n', g, 'text', 'caf' || chr(233) || ' ''quoted'' "x"') FROM generate_series(1, 5000) g;
CREATE INDEX projects_name ON projects (name);
SQL
  before=$(in_container "$name" psql -U bk -d app -tA -c "SELECT count(*), md5(string_agg(id || name || meta::text, ',' ORDER BY id)) FROM projects")
  PG_CONTAINER=$name BACKUP_DIR=$work "$here/backup-postgres.sh"
  dump=$(ls "$work"/postgres-*.dump)
  # A restore beside the live database, then a refusal to overwrite without confirmation.
  PG_CONTAINER=$name TARGET_DB=restored "$here/restore-postgres.sh" "$dump"
  after=$(in_container "$name" psql -U bk -d restored -tA -c "SELECT count(*), md5(string_agg(id || name || meta::text, ',' ORDER BY id)) FROM projects")
  idx=$(in_container "$name" psql -U bk -d restored -tA -c "SELECT count(*) FROM pg_indexes WHERE tablename = 'projects'")
  echo "before: $before"; echo "after:  $after"; echo "indexes restored: $idx"
  [ "$before" = "$after" ] || die "restored data differs"
  [ "$idx" = "2" ] || die "indexes were not restored"
  if PG_CONTAINER=$name TARGET_DB=restored "$here/restore-postgres.sh" "$dump" 2>/dev/null; then die "overwrite was not refused"; fi
  # A damaged backup is refused before anything runs.
  cp "$dump" "$work/bad.dump"; cp "$dump.sha256" "$work/bad.dump.sha256"
  sed -i 's/postgres-[^ ]*/bad.dump/' "$work/bad.dump.sha256"
  printf 'X' | dd of="$work/bad.dump" bs=1 seek=100 conv=notrunc 2>/dev/null
  if PG_CONTAINER=$name TARGET_DB=other "$here/restore-postgres.sh" "$work/bad.dump" 2>/dev/null; then die "corrupt backup was accepted"; fi
  echo "PASS: postgres backup restored byte-identical; overwrite and corrupt backup refused"
  ;;
clickhouse)
  name=logsphere-verify-chbackup-$suffix
  "$CONTAINER_CLI" run -d --name "$name" --label logsphere-verify=1 --memory 1g \
    -e CLICKHOUSE_USER=bk -e CLICKHOUSE_PASSWORD=bk-test-only \
    docker.io/clickhouse/clickhouse-server:25.8.9 >/dev/null
  wait_for 40 in_container "$name" clickhouse-client --query "SELECT 1"
  in_container "$name" clickhouse-client --multiquery <<'SQL'
CREATE TABLE logs (tenant_id UUID, event_id String, timestamp DateTime64(6, 'UTC'), message String, attributes String, tags Array(String))
ENGINE = ReplacingMergeTree ORDER BY (tenant_id, timestamp, event_id) PARTITION BY toYYYYMM(timestamp);
INSERT INTO logs SELECT generateUUIDv4(), toString(number), now64(6) - number, concat('caf', char(195, 169), ' message ', toString(number), ' \'quoted\' "x"'), '{"n":1}', ['a','b'] FROM numbers(20000);
SQL
  q="SELECT count(), sum(cityHash64(tenant_id, event_id, toUnixTimestamp64Micro(timestamp), message, attributes, tags)) FROM"
  before=$(in_container "$name" clickhouse-client --query "$q logs")
  CH_CONTAINER=$name BACKUP_DIR=$work "$here/backup-clickhouse.sh"
  file=$(ls "$work"/clickhouse-logs-*.tar.gz)
  CH_CONTAINER=$name TARGET_TABLE=logs_restored "$here/restore-clickhouse.sh" "$file"
  after=$(in_container "$name" clickhouse-client --query "$q logs_restored")
  echo "before: $before"; echo "after:  $after"
  [ "$before" = "$after" ] || die "restored data differs"
  if CH_CONTAINER=$name TARGET_TABLE=logs_restored "$here/restore-clickhouse.sh" "$file" 2>/dev/null; then die "overwrite was not refused"; fi
  echo "PASS: clickhouse backup restored with identical row count and content hash; overwrite refused"
  ;;
*) die "usage: $0 postgres|clickhouse" ;;
esac
