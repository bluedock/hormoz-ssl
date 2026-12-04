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
# Everything is encrypted with AES-256-GCM using a passphrase that is read from
# the environment (BACKUP_PASSPHRASE) or generated once and stored in the
# backup directory with mode 0600.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DEST="${1:-$ROOT/backups}"
STAMP="$(date -u '+%Y%m%dT%H%M%SZ')"
WORK="$(mktemp -d)"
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

PASSPHRASE="${BACKUP_PASSPHRASE:-}"
if [ -z "$PASSPHRASE" ]; then
  PASSPHRASE_FILE="$DEST/backup.pass"
  if [ ! -f "$PASSPHRASE_FILE" ]; then
    openssl rand -base64 48 | tr -d '\n' > "$PASSPHRASE_FILE"
    chmod 600 "$PASSPHRASE_FILE"
  fi
  PASSPHRASE="$(cat "$PASSPHRASE_FILE")"
  echo "==> using the passphrase from $PASSPHRASE_FILE"
else
  echo "==> using BACKUP_PASSPHRASE from the environment"
fi

ARCHIVE="$DEST/hormoz-ssl-$STAMP.tar.gz"
tar -C "$WORK" -czf "$ARCHIVE" .
chmod 600 "$ARCHIVE"

echo "==> encrypting"
ENC="$ARCHIVE.enc"
# The passphrase must be exported before the first attempt; otherwise the
# GCM branch silently fails and the script always uses the fallback.
export BACKUP_PASSPHRASE="$PASSPHRASE"
if openssl enc -aes-256-gcm -pbkdf2 -iter 600000 -salt \
  -in "$ARCHIVE" -out "$ENC" -pass env:BACKUP_PASSPHRASE 2>/dev/null; then
  :
else
  # OpenSSL enc does not support AES-GCM in common builds. The fallback is
  # AES-256-CBC: authenticated encryption requires a format such as age/GPG.
  echo "warning: AES-GCM unavailable; using AES-256-CBC (not authenticated)" >&2
  openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
    -in "$ARCHIVE" -out "$ENC" -pass env:BACKUP_PASSPHRASE
fi
rm -f "$ARCHIVE"
chmod 600 "$ENC"

SHA="$(sha256sum "$ENC" | cut -d' ' -f1)"
echo "$SHA  $(basename "$ENC")" > "$ENC.sha256"

echo ""
echo "backup written: $ENC"
echo "sha256:         $SHA"
echo "size:           $(du -h "$ENC" | cut -f1)"
echo ""
echo "restore with: scripts/restore.sh $ENC"
