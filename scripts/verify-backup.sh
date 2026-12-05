#!/usr/bin/env bash
# Rehearse a backup restore without touching the live database.
#
#   scripts/verify-backup.sh <backup.age> [scratch-database-name]
#
# The script restores into a scratch database, checks that certificates and
# users are readable and that a restored certificate still parses, then drops
# the scratch database again. Set KEEP_SCRATCH=1 to inspect it afterwards.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

BACKUP="${1:-}"
if [ -z "$BACKUP" ] || [ ! -f "$BACKUP" ]; then
  echo "usage: scripts/verify-backup.sh <backup.age> [scratch-db]" >&2
  exit 2
fi

SCRATCH="${2:-hormoz_dr_$(date -u '+%Y%m%dT%H%M%SZ')}"
# The scratch name is interpolated into SQL. Restrict it to a safe identifier.
if ! [[ "$SCRATCH" =~ ^[A-Za-z0-9_]{1,63}$ ]]; then
  echo "invalid scratch database name" >&2
  exit 2
fi

cleanup() {
  if [ "${KEEP_SCRATCH:-}" = "1" ]; then
    return
  fi
  docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d postgres \
    -c "DROP DATABASE IF EXISTS \"$SCRATCH\";" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> restoring the backup into the scratch database $SCRATCH"
bash scripts/restore.sh "$BACKUP" "$SCRATCH"

echo "==> checking the restored rows"
CERTS="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" \
  -t -A -c 'SELECT count(*) FROM certificates;')"
USERS="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" \
  -t -A -c 'SELECT count(*) FROM users;')"
if ! [[ "$CERTS" =~ ^[0-9]+$ ]] || ! [[ "$USERS" =~ ^[0-9]+$ ]]; then
  echo "error: could not count the restored rows" >&2
  exit 1
fi
if [ "$CERTS" -eq 0 ] || [ "$USERS" -eq 0 ]; then
  echo "error: the restored database has no certificates or no users" >&2
  exit 1
fi

echo "==> checking that a restored certificate still parses"
PEM="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" \
  -t -A -c 'SELECT certificate_pem FROM certificates LIMIT 1;')"
if [ -z "$PEM" ] || ! printf '%s\n' "$PEM" | openssl x509 -noout -subject >/dev/null; then
  echo "error: a restored certificate could not be parsed" >&2
  exit 1
fi

echo "==> checking that restored certificates have valid expiry dates"
EXPIRED="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "$SCRATCH" \
  -t -A -c "SELECT count(*) FROM certificates WHERE not_after < now();" 2>/dev/null || echo 0)"
if [ "$EXPIRED" -gt 0 ]; then
  echo "warning: $EXPIRED restored certificate(s) are already expired" >&2
fi

echo ""
echo "disaster-recovery rehearsal passed"
echo "  database:     $SCRATCH"
echo "  certificates: $CERTS"
echo "  users:        $USERS"
echo ""
echo "the scratch database is dropped on exit (KEEP_SCRATCH=1 keeps it)"