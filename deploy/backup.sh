#!/bin/sh
# Back up the database and locally stored traces to one file.
# Usage: ./backup.sh [DIRECTORY]   (default: ./backups)
# Set KEEP_DAYS=14 to also delete backups older than that.
set -eu
umask 077
cd "$(dirname "$0")"
dir=${1:-backups}
mkdir -p "$dir"
out="$dir/openknow-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
trap 'rm -f "$out.partial"' EXIT

# Database first: traces are written before the rows that point to them, so the
# files archived afterwards include everything the dump refers to.
docker compose run --rm -T tools sh -eu -c '
  mkdir -p /backup
  pg_dump -Fc -f /backup/db.dump
  # With S3 storage there are no local traces, so archive an empty directory.
  if [ -d /data/objects ]; then ln -s /data/objects /backup/objects; else mkdir /backup/objects; fi
  tar -czhf - -C /backup db.dump objects
' > "$out.partial"
tar -tzf "$out.partial" > /dev/null
mv "$out.partial" "$out"
if [ -n "${KEEP_DAYS:-}" ]; then
  find "$dir" -name 'openknow-*.tar.gz' -mtime "+$KEEP_DAYS" -delete
fi
echo "$out"
