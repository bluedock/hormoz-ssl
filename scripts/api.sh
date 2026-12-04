#!/bin/sh
# Convenience wrapper for the local Hormoz SSL API.
#
#   scripts/api.sh <method> <path> [json-body]
#
# The deployment hostname must resolve to the proxy. Use HORMOZ_RESOLVE=1 to
# pin it to 127.0.0.1 (handy for local testing without touching /etc/hosts).
set -e

BASE="${HORMOZ_API_BASE:-https://ca.hormoz-ssl.local:9443}"
DOMAIN="${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}"
METHOD="${1:-GET}"
PATH_="${2:-/api/health}"
BODY="${3:-}"

if [ -n "${HORMOZ_TOKEN:-}" ]; then
  AUTH="Authorization: Bearer ${HORMOZ_TOKEN}"
else
  AUTH=""
fi

# Verify the server certificate against the local CA. --insecure is only a
# last resort when no CA file is configured, and it is reported.
if [ -n "${HORMOZ_CA_CERT:-}" ] && [ -f "$HORMOZ_CA_CERT" ]; then
  set -- --cacert "$HORMOZ_CA_CERT"
elif [ -f "$(dirname "$0")/../.cache/ca.crt" ]; then
  set -- --cacert "$(dirname "$0")/../.cache/ca.crt"
else
  echo "warning: no CA certificate found; TLS verification is disabled" >&2
  set -- -k
fi

if [ "${HORMOZ_RESOLVE:-0}" = "1" ]; then
  HOSTPART="$(echo "$BASE" | sed -e 's#https://##' -e 's#/.*##')"
  set -- "$@" --resolve "${HOSTPART}:127.0.0.1"
fi

if [ -n "$BODY" ]; then
  exec curl -sS "$@" -X "$METHOD" "${BASE}${PATH_}" \
    -H "Content-Type: application/json" \
    ${AUTH:+-H "$AUTH"} \
    --data-binary "$BODY"
else
  exec curl -sS "$@" -X "$METHOD" "${BASE}${PATH_}" ${AUTH:+-H "$AUTH"}
fi
