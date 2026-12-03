#!/usr/bin/env bash
# Restore a pg_dump backup into a database. Refuses to touch the live database by accident.
#   PG_CONTAINER=... TARGET_DB=logsphere_restore ./restore-postgres.sh backups/postgres-X.dump
# TARGET_DB is created if missing. To overwrite an existing database that is not empty
# add  CONFIRM_OVERWRITE=<TARGET_DB>  (the name again, as a deliberate second step).
. "$(dirname "$0")/common.sh"

file=${1:-}
[ -f "$file" ] || die "usage: $0 <backup.dump>"
PG_CONTAINER=${PG_CONTAINER:-logsphere-postgres-1}
TARGET_DB=${TARGET_DB:?set TARGET_DB (use a new name to restore beside the live database)}
case $TARGET_DB in *[!A-Za-z0-9_]*|'') die "TARGET_DB may contain letters, digits and _ only" ;; esac
running "$PG_CONTAINER" || die "container $PG_CONTAINER is not running"
verify_checksum "$file"

psql_in() { in_container "$PG_CONTAINER" sh -c 'exec psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -tA "$@"' sh "$@"; }

exists=$(psql_in -c "SELECT 1 FROM pg_database WHERE datname = '$TARGET_DB'")
if [ "$exists" = "1" ]; then
  tables=$(in_container "$PG_CONTAINER" sh -c "exec psql -U \"\$POSTGRES_USER\" -d $TARGET_DB -tA -c \"SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'\"")
  if [ "$tables" != "0" ] && [ "${CONFIRM_OVERWRITE:-}" != "$TARGET_DB" ]; then
    die "database $TARGET_DB already has $tables tables; set CONFIRM_OVERWRITE=$TARGET_DB to replace them"
  fi
else
  psql_in -c "CREATE DATABASE $TARGET_DB"
fi

# --clean --if-exists drops each object before recreating it; --exit-on-error stops at the first failure.
in_container "$PG_CONTAINER" sh -c "exec pg_restore -U \"\$POSTGRES_USER\" -d $TARGET_DB --clean --if-exists --no-owner --no-acl --exit-on-error" < "$file"
echo "restored $file into database $TARGET_DB"
