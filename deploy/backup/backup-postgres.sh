#!/usr/bin/env bash
# Logical PostgreSQL backup (pg_dump custom format, compressed) of the control-plane database.
#   PG_CONTAINER=logsphere-postgres-1 BACKUP_DIR=./backups ./backup-postgres.sh
# Restores with restore-postgres.sh. Contains password hashes, key hashes and tenant metadata:
# protect and encrypt the backup directory like the database itself.
. "$(dirname "$0")/common.sh"

PG_CONTAINER=${PG_CONTAINER:-logsphere-postgres-1}
BACKUP_DIR=${BACKUP_DIR:-./backups}
KEEP=${KEEP:-14}
running "$PG_CONTAINER" || die "container $PG_CONTAINER is not running"
mkdir -p "$BACKUP_DIR"
umask 077

final="$BACKUP_DIR/postgres-$(stamp).dump"
tmp="$final.partial"
trap 'rm -f "$tmp"' EXIT
# Credentials come from the container environment ($POSTGRES_USER / $POSTGRES_DB).
in_container "$PG_CONTAINER" sh -c 'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom --compress=6 --no-owner --no-acl' > "$tmp"
finish_file "$tmp" "$final"
trap - EXIT
prune "$BACKUP_DIR" 'postgres-*.dump' "$KEEP"
