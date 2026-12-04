#!/usr/bin/env bash
# Renew the certificate of the proxy when it is close to its expiry.
#
#   scripts/renew-proxy-cert.sh
#
# The script is meant to run from a timer. It issues a new certificate only
# when the one that is in place expires within the window, so it can run
# every day without touching the CA on every run.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

DOMAIN="${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}"
CERT="$ROOT/deployment/caddy/certs/$DOMAIN.crt"
# Renew when less than a third of the lifetime is left.
WINDOW_DAYS="${HORMOZ_PROXY_RENEW_WINDOW_DAYS:-30}"

# The proxy serves two certificates: one for the hostname and one for the
# address. Both are checked, and the script only issues the ones that are
# close to their expiry.
PUBLIC_IP="${HORMOZ_PUBLIC_IP:-}"
NEEDED=0

for FILE in "$CERT" ${PUBLIC_IP:+"$ROOT/deployment/caddy/certs/$PUBLIC_IP.crt"}; do
  if [ ! -f "$FILE" ]; then
    echo "$(basename "$FILE") is missing, a new certificate is needed"
    NEEDED=1
    continue
  fi
  EXPIRY=$(openssl x509 -in "$FILE" -noout -enddate 2>/dev/null | cut -d= -f2)
  if [ -z "$EXPIRY" ]; then
    echo "$(basename "$FILE") cannot be read, a new certificate is needed"
    NEEDED=1
    continue
  fi
  DAYS_LEFT=$(( ( $(date -d "$EXPIRY" +%s 2>/dev/null || echo 0) - $(date +%s) ) / 86400 ))
  if [ "$DAYS_LEFT" -gt "$WINDOW_DAYS" ]; then
    echo "$(basename "$FILE") is valid for another $DAYS_LEFT days"
  else
    echo "$(basename "$FILE") expires in $DAYS_LEFT days, it is renewed"
    NEEDED=1
  fi
done

if [ "$NEEDED" -eq 0 ]; then
  echo "nothing to do"
  exit 0
fi

if bash "$ROOT/scripts/issue-proxy-cert.sh"; then
  echo "the certificate of the proxy was renewed"
else
  echo "the renewal failed; the certificate that is in place stays active" >&2
  exit 1
fi
