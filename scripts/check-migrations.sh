#!/usr/bin/env bash
# Fails when a migration that was already applied has changed. The schema of
# a running database follows the files that are on the disk, so a changed
# file silently leaves the database in a state that nobody planned for.
set -euo pipefail

cd "$(dirname "$0")/.."

manifest="backend/internal/store/migrations.sha256"
if [[ ! -f "$manifest" ]]; then
  echo "the manifest $manifest is missing" >&2
  exit 1
fi

if ! sha256sum --check --quiet "$manifest"; then
  echo "a migration changed. A new migration has to carry the change." >&2
  exit 1
fi

echo "the migrations are unchanged"
