#!/usr/bin/env bash
# Backup the Hormoz SSL state.
#
#   scripts/backup.sh [destination-directory]
#
# The backup contains:
#   - a PostgreSQL dump of the management database
#   - the online CA material (intermediate key, configuration, certificates)
#   - the offline Root CA material
#
# Everything is encrypted with an AEAD cipher (ChaCha20-Poly1305 through age,
# with a scrypt-derived key). The passphrase is read from:
#   - BACKUP_PASSPHRASE environment variable (highest priority)
#   - BACKUP_PASSPHRASE_FILE environment variable (path to a file containing the passphrase)
#   - If neither is set, a new passphrase is generated and written to the file
#     specified by BACKUP_PASSPHRASE_FILE, or to a file in the backup directory
#     named .backup-passphrase (not backup.pass to avoid accidental exposure)
#     with mode 0600.
#
# A tampered archive fails to decrypt instead of producing silently corrupted data.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DEST="${1:-$ROOT/backups}"
STAMP="$(date -u '+%Y%m%dT%H%M%SZ')"
WORK="$(mktemp -d -t hormoz-backup-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$DEST"
chmod 700 "$DEST"

echo "==> collecting the database dump"
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" \
  --format=custom --no-owner --no-privileges > "$WORK/database.dump"
ls -l "$WORK/database.dump"

echo "==> collecting the CA material"
mkdir -p "$WORK/ca"
cp -a ca/step-ca "$WORK/ca/step-ca"
cp -a ca/offline-root "$WORK/ca/offline-root"
cp -a ca/certs "$WORK/ca/certs"
cp -a ca/public "$WORK/ca/public"
chmod -R go-rwx "$WORK/ca"

echo "==> collecting the deployment configuration"
cp docker-compose.yml "$WORK/"
cp .env "$WORK/env.backup" 2>/dev/null || true
chmod 600 "$WORK/env.backup" 2>/dev/null || true

# Determine passphrase source
PASSPHRASE="${BACKUP_PASSPHRASE:-}"
PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-}"

if [ -z "$PASSPHRASE" ]; then
  if [ -n "$PASSPHRASE_FILE" ] && [ -f "$PASSPHRASE_FILE" ]; then
    PASSPHRASE="$(cat "$PASSPHRASE_FILE" 2>/dev/null | tr -d '\n')"
    echo "==> using passphrase from $PASSPHRASE_FILE"
  elif [ -n "$PASSPHRASE_FILE" ]; then
    # Generate a new passphrase and store it in the specified file
    openssl rand -base64 48 | tr -d '\n' > "$PASSPHRASE_FILE"
    chmod 600 "$PASSPHRASE_FILE"
    PASSPHRASE="$(cat "$PASSPHRASE_FILE")"
    echo "==> generated new passphrase at $PASSPHRASE_FILE"
  else
    # Default to a hidden file in the backup directory (not backup.pass)
    PASSPHRASE_FILE="$DEST/.backup-passphrase"
    if [ ! -f "$PASSPHRASE_FILE" ]; then
      openssl rand -base64 48 | tr -d '\n' > "$PASSPHRASE_FILE"
      chmod 600 "$PASSPHRASE_FILE"
    fi
    PASSPHRASE="$(cat "$PASSPHRASE_FILE" 2>/dev/null | tr -d '\n')"
    echo "==> using passphrase from $PASSPHRASE_FILE"
  fi
else
  echo "==> using BACKUP_PASSPHRASE from the environment"
fi

if [ -z "$PASSPHRASE" ]; then
  echo "error: failed to obtain a backup passphrase" >&2
  exit 1
fi

ARCHIVE="$DEST/hormoz-ssl-$STAMP.tar.gz"
tar -C "$WORK" -czf "$ARCHIVE" .
chmod 600 "$ARCHIVE"

echo "==> encrypting"
if ! command -v age >/dev/null 2>&1; then
  echo "error: age is required for authenticated encryption (apt install age)" >&2
  exit 1
fi
ENC="$ARCHIVE.age"
# age -p derives the key with scrypt and encrypts with ChaCha20-Poly1305.
# It authenticates the whole archive: a modified ciphertext is rejected.
# There is deliberately no unauthenticated fallback.
if ! printf '%s\n' "$PASSPHRASE" | age -p -o "$ENC" "$ARCHIVE"; then
  echo "error: encryption failed; no backup was written" >&2
  rm -f "$ARCHIVE"
  exit 1
fi
rm -f "$ARCHIVE"
chmod 600 "$ENC"

# age provides authenticated encryption (ChaCha20-Poly1305 AEAD).
# The SHA-256 is recorded for reference but is not a security control.
SHA="$(sha256sum "$ENC" | cut -d' ' -f1)"
echo "$SHA  $(basename "$ENC")" > "$ENC.sha256"

echo ""
echo "backup written: $ENC"
echo "sha256:         $SHA"
echo "size:           $(du -h "$ENC" | cut -f1)"
echo ""
echo "restore with: scripts/restore.sh $ENC"
echo "  (set BACKUP_PASSPHRASE or BACKUP_PASSPHRASE_FILE to provide the passphrase)"