#!/usr/bin/env bash
# Shared helpers. Sourced by the other scripts.
set -Eeuo pipefail

if [ -z "${CONTAINER_CLI:-}" ]; then
  if command -v podman >/dev/null 2>&1; then CONTAINER_CLI=podman
  elif command -v docker >/dev/null 2>&1; then CONTAINER_CLI=docker
  else echo "need podman or docker (or set CONTAINER_CLI)" >&2; exit 2; fi
fi
export CONTAINER_CLI
# Git Bash on Windows rewrites /paths in arguments; harmless elsewhere.
export MSYS_NO_PATHCONV=1

die() { echo "error: $*" >&2; exit 1; }

# Passwords are read from the container's own environment, never passed on a command line
# (which would show in `ps`) and never written to the backup directory.
in_container() { local name=$1; shift; "$CONTAINER_CLI" exec -i "$name" "$@"; }

running() { [ "$("$CONTAINER_CLI" inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]; }

stamp() { date -u +%Y%m%dT%H%M%SZ; }

# Write to a temp name and rename on success, so an interrupted backup never looks complete.
finish_file() {
  local tmp=$1 final=$2
  [ -s "$tmp" ] || die "backup is empty: $tmp"
  ( cd "$(dirname "$final")" && sha256sum "$(basename "$tmp")" | sed "s|$(basename "$tmp")|$(basename "$final")|" > "$(basename "$final").sha256" )
  mv "$tmp" "$final"
  echo "$final"
}

verify_checksum() {
  local file=$1
  [ -f "$file.sha256" ] || die "no checksum file for $file"
  ( cd "$(dirname "$file")" && sha256sum -c "$(basename "$file").sha256" >/dev/null ) || die "checksum mismatch: $file"
}

# Keep the newest N backups of a kind.
prune() {
  local dir=$1 pattern=$2 keep=$3
  # shellcheck disable=SC2012
  ls -1t "$dir"/$pattern 2>/dev/null | tail -n +"$((keep + 1))" | while read -r old; do
    rm -f -- "$old" "$old.sha256"
  done
}
