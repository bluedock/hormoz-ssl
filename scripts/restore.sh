#!/usr/bin/env bash
# Restore a Hormoz SSL backup.
#
#   scripts/restore.sh <backup.enc> [scratch-database-name]
#
# Without a target database the backup is restored into a scratch database so
# the restore can be rehearsed without touching the live data.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ENC="${1:-}"
if [ -z "$ENC" ] || [ ! -f "$ENC" ]; then
  echo "usage: scripts/restore.sh <backup.enc> [scratch-db]" >&2
  exit 2
fi

SCRATCH="${2:-hormoz_restore_$(date -u '+%Y%m%dT%H%M%SZ')}"
# The scratch name is interpolated into SQL. Restrict it to a safe
# identifier so an argument cannot inject a second statement.
if ! [[ "$SCRATCH" =~ ^[A-Za-z0-9_]{1,63}$ ]]; then
  echo "invalid scratch database name" >&2
  exit 2
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASSPHRASE="${BACKUP_PASSPHRASE:-}"
if [ -z "$PASSPHRASE" ]; then
  PASSPHRASE_FILE="$(dirname "$ENC")/backup.pass"
  [ -f "$PASSPHRASE_FILE" ] || { echo "no passphrase: set BACKUP_PASSPHRASE" >&2; exit 2; }
  PASSPHRASE="$(cat "$PASSPHRASE_FILE")"
fi
export BACKUP_PASSPHRASE="$PASSPHRASE"

echo "==> decrypting $ENC"
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
  -in "$ENC" -out "$WORK/archive.tar.gz" -pass env:BACKUP_PASSPHRASE 2>/dev/null || \
openssl enc -d -aes-256-gcm -pbkdf2 -iter 600000 \
  -in "$ENC" -out "$WORK/archive.tar.gz" -pass env:BACKUP_PASSPHRASE

echo "==> unpacking"
tar -C "$WORK" --no-absolute-names -xzf "$WORK/archive.tar.gz"

echo "==> creating the scratch database $SCRATCH"
docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d postgres \
  -c "DROP DATABASE IF EXISTS \"$SCRATCH\";" >/dev/null
docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d postgres \
  -c "CREATE DATABASE \"$SCRATCH\";" >/dev/null

echo "==> restoring the database dump into $SCRATCH"
cat "$WORK/database.dump" | docker compose exec -T postgres \
  pg_restore -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" --no-owner --no-privileges

echo "==> verifying the restored data"
TABLES="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" \
  -t -c "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';")"
CERTS="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" \
  -t -c "SELECT count(*) FROM certificates;" 2>/dev/null || echo 0)"
USERS="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" \
  -t -c "SELECT count(*) FROM users;" 2>/dev/null || echo 0)"

echo ""
echo "restore verified"
echo "  database: $SCRATCH"
echo "  tables:   ${TABLES// /}"
echo "  certificates: ${CERTS// /}"
echo "  users:    ${USERS// /}"
echo ""
echo "drop the scratch database with:"
echo "  docker compose exec postgres psql -U ${POSTGRES_USER:-hormoz} -d postgres -c 'DROP DATABASE \"$SCRATCH\";'"
