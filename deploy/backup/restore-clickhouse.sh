#!/usr/bin/env bash
# Restore a ClickHouse backup into a NEW table name. Never overwrites an existing table.
#   CH_CONTAINER=... TARGET_TABLE=logs_restored ./restore-clickhouse.sh backups/clickhouse-logs-X.tar.gz
# To replace the live table: restore to a new name, check the row count, then
#   RENAME TABLE logs TO logs_old, logs_restored TO logs   (one atomic statement).
. "$(dirname "$0")/common.sh"

file=${1:-}
[ -f "$file" ] || die "usage: $0 <backup.tar.gz>"
CH_CONTAINER=${CH_CONTAINER:-logsphere-clickhouse-1}
TARGET_TABLE=${TARGET_TABLE:?set TARGET_TABLE (a table name that does not exist yet)}
case $TARGET_TABLE in *[!A-Za-z0-9_]*|'') die "TARGET_TABLE may contain letters, digits and _ only" ;; esac
running "$CH_CONTAINER" || die "container $CH_CONTAINER is not running"
verify_checksum "$file"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -C "$work" -xzf "$file" schema.sql data.native rows

ch() { in_container "$CH_CONTAINER" clickhouse-client "$@"; }
[ "$(ch --query "EXISTS TABLE $TARGET_TABLE")" = "0" ] || die "table $TARGET_TABLE already exists"

# The stored statement names the original table: rewrite only the name after CREATE TABLE.
sed -E '1,/^CREATE TABLE/ s/^CREATE TABLE [^ ]+/CREATE TABLE '"$TARGET_TABLE"'/' "$work/schema.sql" > "$work/create.sql"
ch --multiquery < "$work/create.sql"
ch --query "INSERT INTO $TARGET_TABLE FORMAT Native" < "$work/data.native"

expected=$(cat "$work/rows")
got=$(ch --query "SELECT count() FROM $TARGET_TABLE")
echo "restored into $TARGET_TABLE: $got rows (backup recorded $expected at export start)"
if [ "$expected" -gt 0 ] && [ "$got" -eq 0 ]; then die "restore produced no rows"; fi
