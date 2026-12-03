#!/usr/bin/env bash
# ClickHouse backup of the logs table: schema (SHOW CREATE) plus all rows in Native format.
#   CH_CONTAINER=logsphere-clickhouse-1 BACKUP_DIR=./backups ./backup-clickhouse.sh
# Full copy every time (no incremental). Rows past their TTL are not exported. For multi-terabyte
# data use ClickHouse BACKUP to object storage instead (see deploy/README.md).
# The result is a tar.gz holding schema.sql and data.native.
. "$(dirname "$0")/common.sh"

CH_CONTAINER=${CH_CONTAINER:-logsphere-clickhouse-1}
TABLE=${TABLE:-logs}
BACKUP_DIR=${BACKUP_DIR:-./backups}
KEEP=${KEEP:-14}
case $TABLE in *[!A-Za-z0-9_]*|'') die "TABLE may contain letters, digits and _ only" ;; esac
running "$CH_CONTAINER" || die "container $CH_CONTAINER is not running"
mkdir -p "$BACKUP_DIR"
umask 077

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
final="$BACKUP_DIR/clickhouse-$TABLE-$(stamp).tar.gz"
tmp="$final.partial"

# clickhouse-client reads CLICKHOUSE_USER / CLICKHOUSE_PASSWORD from the container environment.
ch() { in_container "$CH_CONTAINER" clickhouse-client "$@"; }

ch --query "SHOW CREATE TABLE $TABLE FORMAT TSVRaw" > "$work/schema.sql"
[ -s "$work/schema.sql" ] || die "table $TABLE not found"
rows_expected=$(ch --query "SELECT count() FROM $TABLE")
ch --query "SELECT * FROM $TABLE FORMAT Native" > "$work/data.native"
echo "$rows_expected" > "$work/rows"
tar -C "$work" -czf "$tmp" schema.sql data.native rows
finish_file "$tmp" "$final"
echo "rows at start of export: $rows_expected (rows arriving during the export may or may not be included)" >&2
prune "$BACKUP_DIR" "clickhouse-$TABLE-*.tar.gz" "$KEEP"
