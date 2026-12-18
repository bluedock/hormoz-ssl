#!/usr/bin/env bash
# Check that the deployment environment file is complete and holds no
# placeholder of the template. Used by the CI and before a deployment.
#
#   scripts/check-env.sh [path-to-env-file]
#
set -euo pipefail

ENV_FILE="${1:-.env}"

fail() { echo "check-env: $*" >&2; exit 1; }

[ -f "$ENV_FILE" ] || fail "$ENV_FILE does not exist (copy .env.example or run scripts/bootstrap.sh)"

# Read the file as KEY=VALUE lines. No eval: the file holds secrets.
declare -A ENV=()
lineno=0
while IFS= read -r line || [ -n "$line" ]; do
  lineno=$((lineno + 1))
  line="${line%$'\r'}"
  case "$line" in
    ''|'#'*) continue ;;
  esac
  case "$line" in
    *=*) key="${line%%=*}"; value="${line#*=}" ;;
    *) fail "$ENV_FILE line $lineno is not KEY=VALUE" ;;
  esac
  value="${value%\"}"
  value="${value#\"}"
  value="${value%\'}"
  value="${value#\'}"
  ENV["$key"]="$value"
done < "$ENV_FILE"

for key in \
  HORMOZ_JWT_SECRET \
  HORMOZ_KEYRING_SECRET \
  HORMOZ_KEYRING_SALT \
  HORMOZ_PUBLIC_ACME_URL \
  HORMOZ_PUBLIC_IP \
  HORMOZ_BOOTSTRAP_ADMIN_PASSWORD \
  POSTGRES_PASSWORD \
  GRAFANA_ADMIN_PASSWORD; do
  [ -n "${ENV[$key]:-}" ] || fail "$key is missing or empty in $ENV_FILE"
done

for key in "${!ENV[@]}"; do
  case "${ENV[$key]}" in
    *CHANGE_ME*) fail "$key still carries the placeholder of the template" ;;
  esac
done

jwt="${ENV[HORMOZ_JWT_SECRET]}"
[ "${#jwt}" -ge 32 ] || fail "HORMOZ_JWT_SECRET must be at least 32 characters"

secret="${ENV[HORMOZ_KEYRING_SECRET]}"
[ "${#secret}" -ge 32 ] || fail "HORMOZ_KEYRING_SECRET must be at least 32 characters"

# The salt of the software keyring: base64 (raw or padded) of at least
# 16 bytes. Padding is added when the file carries the raw form.
salt="${ENV[HORMOZ_KEYRING_SALT]}"
case $(( ${#salt} % 4 )) in
  0) ;;
  2) salt="${salt}==" ;;
  3) salt="${salt}=" ;;
  *) fail "HORMOZ_KEYRING_SALT is not valid base64" ;;
esac
decoded_bytes="$(printf '%s' "$salt" | base64 -d 2>/dev/null | wc -c)"
[ "$decoded_bytes" -ge 16 ] || fail "HORMOZ_KEYRING_SALT must decode to at least 16 bytes"

echo "check-env: $ENV_FILE is complete and holds no placeholder"
