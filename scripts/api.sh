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

if [ "${HORMOZ_RESOLVE:-0}" = "1" ]; then
  HOSTPART="$(echo "$BASE" | sed -e 's#https://##' -e 's#/.*##')"
  set -- curl -sk --resolve "${HOSTPART}:127.0.0.1"
else
  set -- curl -sk
fi

if [ -n "$BODY" ]; then
  exec "$@" -X "$METHOD" "${BASE}${PATH_}" \
    -H "Content-Type: application/json" \
    ${AUTH:+-H "$AUTH"} \
    -d "$BODY"
else
  exec "$@" -X "$METHOD" "${BASE}${PATH_}" ${AUTH:+-H "$AUTH"}
fi
