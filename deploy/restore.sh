#!/bin/sh
# Replace the database with a backup, and put back its locally stored traces.
# Usage: ./restore.sh BACKUP.tar.gz
set -eu
[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: $0 BACKUP.tar.gz" >&2; exit 2; }
file=$(realpath "$1")
cd "$(dirname "$0")"
tar -tzf "$file" > /dev/null
printf 'Replace the current OpenKnow database with %s? [y/N] ' "$file"
read -r answer
case $answer in y|Y|yes) ;; *) echo "Cancelled."; exit 1 ;; esac

docker compose stop app
docker compose run --rm -T tools sh -eu -c '
  mkdir -p /backup
  tar -xzf - -C /backup
  pg_restore --clean --if-exists --no-owner --single-transaction --exit-on-error -d "$PGDATABASE" /backup/db.dump
  cp -a /backup/objects /data/
  chown -R 65532:65532 /data
' < "$file"
docker compose up -d --wait app
echo "Restored."
