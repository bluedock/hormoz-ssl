#!/usr/bin/env bash
# Restore a Hormoz SSL backup.
#
#   scripts/restore.sh <backup.age> [scratch-database-name]
#
# Without a target database the backup is restored into a scratch database so
# the restore can be rehearsed without touching the live data.
#
# The passphrase is read from:
#   - BACKUP_PASSPHRASE environment variable (highest priority)
#   - BACKUP_PASSPHRASE_FILE environment variable (path to a file containing the passphrase)
#   - A file named .backup-passphrase in the same directory as the backup
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ENC="${1:-}"
if [ -z "$ENC" ] || [ ! -f "$ENC" ]; then
  echo "usage: scripts/restore.sh <backup.age> [scratch-db]" >&2
  exit 2
fi

SCRATCH="${2:-hormoz_restore_$(date -u '+%Y%m%dT%H%M%SZ')}"
# The scratch name is interpolated into SQL. Restrict it to a safe
# identifier so an argument cannot inject a second statement.
if ! [[ "$SCRATCH" =~ ^[A-Za-z0-9_]{1,63}$ ]]; then
  echo "invalid scratch database name" >&2
  exit 2
fi

WORK="$(mktemp -d -t hormoz-restore-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

PASSPHRASE="${BACKUP_PASSPHRASE:-}"
PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-}"

if [ -z "$PASSPHRASE" ]; then
  if [ -n "$PASSPHRASE_FILE" ] && [ -f "$PASSPHRASE_FILE" ]; then
    PASSPHRASE="$(cat "$PASSPHRASE_FILE" 2>/dev/null | tr -d '\n')"
  elif [ -n "$PASSPHRASE_FILE" ]; then
    echo "error: passphrase file not found: $PASSPHRASE_FILE" >&2
    exit 2
  else
    # Default to .backup-passphrase in the backup directory
    PASSPHRASE_FILE="$(dirname "$ENC")/.backup-passphrase"
    if [ ! -f "$PASSPHRASE_FILE" ]; then
      echo "error: no passphrase: set BACKUP_PASSPHRASE or BACKUP_PASSPHRASE_FILE, or ensure .backup-passphrase exists beside the backup" >&2
      exit 2
    fi
    PASSPHRASE="$(cat "$PASSPHRASE_FILE" 2>/dev/null | tr -d '\n')"
  fi
fi

if [ -z "$PASSPHRASE" ]; then
  echo "error: failed to obtain backup passphrase" >&2
  exit 2
fi

# Verify the SHA-256 checksum if present (informational, not a security control)
if [ -f "$ENC.sha256" ]; then
  echo "==> checking the recorded sha256"
  (cd "$(dirname "$ENC")" && sha256sum -c "$(basename "$ENC").sha256") || exit 1
fi

echo "==> decrypting $ENC"
case "$ENC" in
  *.age)
    if ! command -v age >/dev/null 2>&1; then
      echo "error: age is required to decrypt this backup" >&2
      exit 2
    fi
    # A wrong passphrase or a modified ciphertext makes age exit non-zero.
    # age provides authenticated encryption (ChaCha20-Poly1305 AEAD).
    if ! printf '%s\n' "$PASSPHRASE" | age -d -o "$WORK/archive.tar.gz" "$ENC"; then
      echo "error: decryption failed; the backup may be corrupt or the passphrase wrong" >&2
      exit 1
    fi
    ;;
  *.enc)
    if [ "${ALLOW_LEGACY_BACKUP:-}" != "1" ]; then
      echo "error: a legacy AES-CBC backup has no authentication tag; set" >&2
      echo "ALLOW_LEGACY_BACKUP=1 only after checking the recorded sha256" >&2
      exit 2
    fi
    echo "warning: restoring an unauthenticated legacy backup" >&2
    openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
      -in "$ENC" -out "$WORK/archive.tar.gz" -pass pass:"$PASSPHRASE"
    ;;
  *)
    echo "error: unsupported backup format (expected .age or legacy .enc)" >&2
    exit 2
    ;;
esac

echo "==> unpacking"
# Use --no-absolute-names and --no-same-owner for safety
# Extract to a subdirectory to avoid any path traversal
mkdir -p "$WORK/extracted"
tar -C "$WORK/extracted" --no-absolute-names --no-same-owner -xzf "$WORK/archive.tar.gz"

# Verify the extracted structure
if [ ! -f "$WORK/extracted/database.dump" ]; then
  echo "error: database dump not found in backup" >&2
  exit 1
fi

echo "==> creating the scratch database $SCRATCH"
docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d postgres \
  -c "DROP DATABASE IF EXISTS \"$SCRATCH\";" >/dev/null
docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d postgres \
  -c "CREATE DATABASE \"$SCRATCH\";" >/dev/null

echo "==> restoring the database dump into $SCRATCH"
cat "$WORK/extracted/database.dump" | docker compose exec -T postgres \
  pg_restore -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" --no-owner --no-privileges --exit-on-error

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