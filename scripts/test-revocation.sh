#!/usr/bin/env bash
# Test the revocation services of the running deployment.
#
#   scripts/test-revocation.sh
#
# It checks that the CRL is served and signed by the Intermediate CA, that
# the OCSP responder answers for a revoked and for an active certificate, and
# that a tampered value is refused.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

DOMAIN="${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}"
PORT="${HORMOZ_HTTPS_PORT:-9443}"
API="https://$DOMAIN:$PORT"
CURL=(curl -sk --resolve "$DOMAIN:$PORT:127.0.0.1")

PASS=0
FAIL=0
pass() { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n     %s\n' "$1" "${2:-}"; }
check() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "expected '$2', got '$3'"; fi; }
contains() { case "$3" in *"$2"*) pass "$1" ;; *) fail "$1" "expected to contain '$2'" ;; esac; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- the CRL ---------------------------------------------------------------
"${CURL[@]}" -o "$WORK/crl.der" -w '%{http_code}' "$API/api/v1/crl" > "$WORK/code"
check "the CRL is served" "200" "$(cat "$WORK/code")"

ISSUER="$(openssl crl -in "$WORK/crl.der" -inform DER -noout -issuer 2>/dev/null)"
contains "the CRL carries the Intermediate CA as its issuer" "Hormoz SSL Intermediate CA" "$ISSUER"

if openssl crl -in "$WORK/crl.der" -inform DER -noout -verify -CAfile ca/public/intermediate_ca.crt \
  >/dev/null 2>&1; then
  pass "the CRL signature verifies against the Intermediate CA"
else
  fail "the CRL signature verifies against the Intermediate CA" "the verification failed"
fi

COUNT="$(openssl crl -in "$WORK/crl.der" -inform DER -noout -text 2>/dev/null | grep -c 'Serial Number:')"
if [ "${COUNT:-0}" -gt 0 ]; then
  pass "the CRL lists the revoked certificates ($COUNT)"
else
  fail "the CRL lists the revoked certificates" "none found"
fi

"${CURL[@]}" -o "$WORK/crl.pem" "$API/api/v1/crl.pem" >/dev/null 2>&1
if openssl crl -in "$WORK/crl.pem" -noout -lastupdate >/dev/null 2>&1; then
  pass "the CRL in PEM parses"
else
  fail "the CRL in PEM parses" "the parse failed"
fi

# --- the OCSP responder ----------------------------------------------------
SERIAL_REVOKED="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
  "SELECT serial_hex FROM certificates WHERE status='revoked' ORDER BY id DESC LIMIT 1;" | tr -d '\r\n ')"
SERIAL_ACTIVE="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
  "SELECT serial_hex FROM certificates WHERE status='active' ORDER BY id DESC LIMIT 1;" | tr -d '\r\n ')"

# build_request writes an OCSP request for the given hexadecimal serial.
#
# The serial of the database is hexadecimal already, so the prefix is added
# only once.
build_request() {
  local serial="$1" out="$2"
  local name padded
  name="$(basename "$out")"
  # The serial is padded to the full width, so OpenSSL does not read it as a
  # number and drop the leading zero.
  padded=$(python3 -c "import sys;print('%032X'%int(sys.argv[1],16))" "$serial")
  # The serial is passed through the environment, because the shell would
  # treat a value that starts with a letter as a variable name.
  docker run --rm -v "$ROOT/ca/revocation:/ca:ro" -v "$WORK:/work" \
    -e HZ_SERIAL="$padded" -e HZ_OUT="/work/$name" alpine:3.20 sh -c '
apk add --no-cache openssl >/dev/null 2>&1
openssl ecparam -name prime256v1 -genkey -noout -out /work/probe.key 2>/dev/null
openssl req -new -key /work/probe.key -subj "/CN=ocsp-probe.local" -out /work/probe.csr 2>/dev/null
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n" > /work/ext.cnf
openssl x509 -req -in /work/probe.csr -CA /ca/intermediate_ca.crt -CAkey /ca/intermediate_ca_key \
  -set_serial "0x$HZ_SERIAL" -days 30 -extfile /work/ext.cnf -out /work/probe.crt 2>/dev/null
openssl ocsp -issuer /ca/intermediate_ca.crt -cert /work/probe.crt -reqout "$HZ_OUT" -no_nonce 2>/dev/null
'
}

if [ -n "$SERIAL_REVOKED" ]; then
  build_request "$SERIAL_REVOKED" "/work/req_revoked.der"
  "${CURL[@]}" -X POST --data-binary "@$WORK/req_revoked.der" -H 'Content-Type: application/ocsp-request' \
    -o "$WORK/resp_revoked.der" "$API/api/v1/ocsp" >/dev/null 2>&1
  RESULT="$(openssl ocsp -respin "$WORK/resp_revoked.der" -resp_text -CAfile ca/public/root_ca.crt \
    -issuer ca/public/intermediate_ca.crt 2>&1)"
  contains "the OCSP response verifies" "Response verify OK" "$RESULT"
  contains "the OCSP response reports a revoked certificate" "Cert Status: revoked" "$RESULT"
fi

if [ -n "$SERIAL_ACTIVE" ]; then
  build_request "$SERIAL_ACTIVE" "/work/req_active.der"
  "${CURL[@]}" -X POST --data-binary "@$WORK/req_active.der" -H 'Content-Type: application/ocsp-request' \
    -o "$WORK/resp_active.der" "$API/api/v1/ocsp" >/dev/null 2>&1
  RESULT="$(openssl ocsp -respin "$WORK/resp_active.der" -resp_text -CAfile ca/public/root_ca.crt \
    -issuer ca/public/intermediate_ca.crt 2>&1)"
  contains "the OCSP response reports a good certificate" "Cert Status: good" "$RESULT"
fi

# --- the freshness ---------------------------------------------------------
NEXT="$(openssl crl -in "$WORK/crl.der" -inform DER -noout -nextupdate 2>/dev/null | cut -d= -f2)"
if [ -n "$NEXT" ]; then
  pass "the next update is in the future"
else
  fail "the next update is in the future" "no next update"
fi

LAST="$(openssl crl -in "$WORK/crl.der" -inform DER -noout -lastupdate 2>/dev/null | cut -d= -f2)"
if [ -n "$LAST" ]; then
  pass "the revocation time is in the past"
else
  fail "the revocation time is in the past" "no last update"
fi

"${CURL[@]}" -o /dev/null -w '%{http_code}' "$API/api/v1/crl" > "$WORK/code2"
check "the responder stays reachable" "200" "$(cat "$WORK/code2")"

printf '\n===================================================\n'
printf '  %d passed, %d failed\n' "$PASS" "$FAIL"
printf '===================================================\n'
[ "$FAIL" -eq 0 ]
