#!/bin/sh
# Scheduled PostgreSQL backups (the backup service in docker-compose.yml).
#
# Every backup.interval_hours, pg_dump writes the whole database in custom format to
# /backups/sec450-<UTC time>.dump, then deletes all but the newest backup.keep dumps.
# Settings come from config.yaml (database and backup sections); the password from
# POSTGRES_PASSWORD (.env). `backup.sh --check` prints the settings and exits;
# `backup.sh --healthy` is the container healthcheck.
# Restore: README.md, "Backups".
set -eu

CONFIG="${SEC450_CONFIG:-/app/config.yaml}"
DIR="${BACKUP_DIR:-/backups}"

# One scalar from a two-level section of config.yaml, e.g. setting database host,
# or the default when the section or key is missing.
setting() {
    v=$(awk -v s="$1" -v k="$2" '
        /^[^ #][^:]*:/ { sec = $1; sub(/:$/, "", sec); next }
        sec == s && $1 == k ":" { v = $2; gsub(/["\047]/, "", v); print v; exit }' "$CONFIG")
    echo "${v:-$3}"
}

HOST=$(setting database host postgres)
PORT=$(setting database port 5432)
NAME=$(setting database name sec450)
USER=$(setting database user sec450)
HOURS=$(setting backup interval_hours 24)
KEEP=$(setting backup keep 7)
INTERVAL=$(awk -v h="$HOURS" 'BEGIN { printf "%d", h * 3600 }')

if [ "${1:-}" = "--check" ]; then
    echo "host=$HOST port=$PORT name=$NAME user=$USER interval_seconds=$INTERVAL keep=$KEEP"
    exit 0
fi
# Docker healthcheck: healthy while the newest dump is younger than two intervals.
if [ "${1:-}" = "--healthy" ]; then
    newest=$(ls -1t "$DIR"/sec450-*.dump 2>/dev/null | head -n 1)
    [ -n "$newest" ] && [ $(( $(date +%s) - $(stat -c %Y "$newest") )) -lt $(( 2 * INTERVAL )) ]
    exit
fi
[ "$INTERVAL" -ge 60 ] || { echo "backup.interval_hours must be at least 1 minute" >&2; exit 1; }
[ "$KEEP" -ge 1 ] || { echo "backup.keep must be at least 1" >&2; exit 1; }
export PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set}"
mkdir -p "$DIR"

while true; do
    file="$DIR/sec450-$(date -u +%Y%m%dT%H%M%SZ).dump"
    if pg_dump -h "$HOST" -p "$PORT" -U "$USER" -d "$NAME" -Fc -f "$file.partial"; then
        mv "$file.partial" "$file"
        echo "backup written: $file ($(du -h "$file" | cut -f1))"
        ls -1t "$DIR"/sec450-*.dump | tail -n +"$((KEEP + 1))" | while read -r old; do
            rm -f "$old" && echo "backup deleted: $old"
        done
    else
        rm -f "$file.partial"
        echo "backup FAILED; next attempt in ${INTERVAL}s" >&2
    fi
    sleep "$INTERVAL"
done
