#!/usr/bin/env bash
# Sign in with the second factor and print the session token.
#
#   scripts/mfa-login.sh
#
# The one-time password is read from standard input and every request body is
# sent on stdin, so neither the password nor the code ever appears in argv,
# the shell history, or the process list.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DOMAIN="${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}"
PORT="${HORMOZ_HTTPS_PORT:-9443}"
BASE="https://$DOMAIN:$PORT"
RESOLVE=(--resolve "$DOMAIN:$PORT:127.0.0.1")

# Verify the local CA instead of disabling certificate checks. Fall back to
# --insecure only when the operator has no CA file yet, and say so loudly.
CURL_TLS=()
if [ -n "${HORMOZ_CA_CERT:-}" ] && [ -f "$HORMOZ_CA_CERT" ]; then
  CURL_TLS=(--cacert "$HORMOZ_CA_CERT")
elif [ -f "$ROOT/.cache/ca.crt" ]; then
  CURL_TLS=(--cacert "$ROOT/.cache/ca.crt")
else
  echo "warning: no CA certificate found; TLS verification is disabled" >&2
  echo "warning: set HORMOZ_CA_CERT to the path of your root CA" >&2
  CURL_TLS=(-k)
fi

ADMIN_PASS=$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)
LOGIN=$(printf '{"username":"admin","password":"%s"}' "$ADMIN_PASS" |
  curl -sS "${CURL_TLS[@]}" "${RESOLVE[@]}" -X POST "$BASE/api/v1/auth/login" \
    -H 'Content-Type: application/json' --data-binary @-)
unset ADMIN_PASS
CHALLENGE=$(printf '%s' "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("challenge",""))')
if [ -z "$CHALLENGE" ]; then
  printf '%s' "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))'
  exit 0
fi

printf 'one-time code: ' >&2
read -r CODE
RESULT=$(printf '{"challenge":"%s","code":"%s"}' "$CHALLENGE" "$CODE" |
  curl -sS "${CURL_TLS[@]}" "${RESOLVE[@]}" -X POST "$BASE/api/v1/auth/mfa/verify" \
    -H 'Content-Type: application/json' --data-binary @-)
unset CODE
printf '%s' "$RESULT" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))'
