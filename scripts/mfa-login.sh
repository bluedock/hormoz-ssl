#!/usr/bin/env bash
# Sign in with the second factor and print the session token.
#
#   scripts/mfa-login.sh
#
# The script reads the one-time password from standard input, so the code is
# never passed on the command line where it would end up in the shell history.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DOMAIN="${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}"
PORT="${HORMOZ_HTTPS_PORT:-9443}"
BASE="https://$DOMAIN:$PORT"
RESOLVE="--resolve $DOMAIN:$PORT:127.0.0.1"

ADMIN_PASS=$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)
LOGIN=$(curl -sk $RESOLVE -X POST "$BASE/api/v1/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}")
CHALLENGE=$(echo "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("challenge",""))')
if [ -z "$CHALLENGE" ]; then
  echo "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))'
  exit 0
fi

printf 'one-time code: ' >&2
read -r CODE
RESULT=$(curl -sk $RESOLVE -X POST "$BASE/api/v1/auth/mfa/verify" \
  -H 'Content-Type: application/json' \
  -d "{\"challenge\":\"$CHALLENGE\",\"code\":\"$CODE\"}")
echo "$RESULT" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))'
