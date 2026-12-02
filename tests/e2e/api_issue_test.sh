#!/usr/bin/env bash
# Issue a certificate through the Hormoz SSL management API and verify it.
#
# Run inside the compose network so the test reaches the API the same way an
# external client would. The ACME HTTP-01 challenge is answered by the API's
# /.well-known/acme-challenge/{token} endpoint, exposed by Caddy under the CA
# hostname.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

DOMAIN="${1:-api-test.hormoz-ssl.local}"
API="${HORMOZ_TEST_API:-http://api:8080/api/v1}"

PW=$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)

echo "== login =="
TOKEN=$(curl -s -X POST "$API/auth/login" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$PW\"}" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
echo "token acquired (${#TOKEN} chars)"

echo "== issue for $DOMAIN =="
RESP=$(curl -s -X POST "$API/certificates" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"domains\":[\"$DOMAIN\"]}")
echo "$RESP" | head -c 1500
echo

echo "== list =="
curl -s "$API/certificates?limit=5" -H "Authorization: Bearer $TOKEN" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print("total:",d["total"]); [print(" -",c["common_name"],c["status"],c["expires_in_days"],"days") for c in d["items"]]'
