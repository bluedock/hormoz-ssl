#!/usr/bin/env bash
# Test the second factor of the running deployment.
#
#   scripts/test-mfa.sh
#
# It enrols a dedicated account with the one-time password, checks that the
# sign in asks for a code, and that a wrong code is refused while the right
# one issues a session token.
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
contains() { case "$3" in *"$2"*) pass "$1" ;; *) fail "$1" "expected to contain '$2', got '${3:0:120}'" ;; esac; }
jqv() { python3 -c "import sys,json;d=json.load(sys.stdin);print(eval('d'+sys.argv[1]))" "$1" 2>/dev/null; }

ADMIN_PASS="$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)"

# The administrator token, with the second factor when it is enabled.
LOGIN="$("${CURL[@]}" -X POST "$API/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}")"
TOKEN="$(echo "$LOGIN" | jqv '["access_token"]')"
CHALLENGE="$(echo "$LOGIN" | jqv '["challenge"]')"
if [ -n "$CHALLENGE" ]; then
  CODE="$(docker compose exec -T api hz-unseal "$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
    "SELECT totp_secret FROM users WHERE username='admin';" | tr -d '\r\n ')" 2>/dev/null \
    | python3 "$ROOT/tests/integration/totp.py")"
  TOKEN="$("${CURL[@]}" -X POST "$API/api/v1/auth/mfa/verify" -H 'Content-Type: application/json' \
    -d "{\"challenge\":\"$CHALLENGE\",\"code\":\"$CODE\"}" | jqv '["access_token"]')"
fi
if [ -z "$TOKEN" ]; then
  echo "could not sign in as the administrator" >&2
  exit 1
fi
pass "the sign in with the second factor returns a token"

# --- the status ------------------------------------------------------------
STATUS="$("${CURL[@]}" -H "Authorization: Bearer $TOKEN" "$API/api/v1/auth/mfa")"
contains "the status endpoint reports the second factor" "mfa_enabled" "$STATUS"

# --- the enrolment ---------------------------------------------------------
# A unique name, so the account of an earlier run does not collide.
USER="mfatest$(date +%s)"
CREATE="$("${CURL[@]}" -X POST "$API/api/v1/users" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"$USER\",\"email\":\"$USER@test.local\",\"password\":\"Mfa-Test-Password-2026\",\"role\":\"operator\"}")"
if [ -z "$(echo "$CREATE" | jqv '["id"]')" ]; then
  fail "the enrolment account is created" "$CREATE"
  printf '\n  %d passed, %d failed\n' "$PASS" "$FAIL"
  exit 1
fi

# The enrolment belongs to the account that holds the token, so the test
# signs in as the test account for that part.
TEST_TOKEN="$("${CURL[@]}" -X POST "$API/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$USER\",\"password\":\"Mfa-Test-Password-2026\"}" | jqv '["access_token"]')"
if [ -z "$TEST_TOKEN" ]; then
  fail "the test account can sign in" "no token"
  printf '\n  %d passed, %d failed\n' "$PASS" "$FAIL"
  exit 1
fi
pass "the test account can sign in"

ENROLL="$("${CURL[@]}" -X POST "$API/api/v1/auth/mfa/enroll" -H "Authorization: Bearer $TEST_TOKEN" \
  -H 'Content-Type: application/json' -d '{}')"
SECRET="$(echo "$ENROLL" | jqv '["secret"]')"
URI="$(echo "$ENROLL" | jqv '["uri"]')"
if [ -n "$SECRET" ]; then pass "the enrolment returns a secret"; else fail "the enrolment returns a secret" "no secret"; fi
contains "the enrolment returns an otpauth URI" "otpauth://totp/" "$URI"

# --- the confirmation ------------------------------------------------------
CODE_HTTP="$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST "$API/api/v1/auth/mfa/confirm" \
  -H "Authorization: Bearer $TEST_TOKEN" -H 'Content-Type: application/json' -d '{"code":"000000"}')"
check "a wrong code is refused" "401" "$CODE_HTTP"

CODE="$(python3 - "$SECRET" <<'PY'
import sys, base64, hmac, hashlib, struct, time
secret = sys.argv[1].strip().upper()
secret += '=' * ((8 - len(secret) % 8) % 8)
key = base64.b32decode(secret)
counter = int(time.time()) // 30
digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
offset = digest[-1] & 0x0f
value = (struct.unpack('>I', digest[offset:offset+4])[0] & 0x7fffffff) % 1000000
print(str(value).zfill(6))
PY
)"
CONFIRM="$("${CURL[@]}" -X POST "$API/api/v1/auth/mfa/confirm" -H "Authorization: Bearer $TEST_TOKEN" \
  -H 'Content-Type: application/json' -d "{\"code\":\"$CODE\"}")"
contains "the right code enables the second factor" '"mfa_enabled":true' "$CONFIRM"

# --- the sign in -----------------------------------------------------------
LOGIN2="$("${CURL[@]}" -X POST "$API/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$USER\",\"password\":\"Mfa-Test-Password-2026\"}")"
CHALLENGE2="$(echo "$LOGIN2" | jqv '["challenge"]')"
if [ -n "$CHALLENGE2" ]; then pass "the sign in now asks for a code"; else fail "the sign in now asks for a code" "$LOGIN2"; fi

WRONG_HTTP="$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST "$API/api/v1/auth/mfa/verify" \
  -H 'Content-Type: application/json' -d "{\"challenge\":\"$CHALLENGE2\",\"code\":\"111111\"}")"
check "a wrong code is refused" "401" "$WRONG_HTTP"

CODE2="$(python3 - "$SECRET" <<'PY'
import sys, base64, hmac, hashlib, struct, time
secret = sys.argv[1].strip().upper()
secret += '=' * ((8 - len(secret) % 8) % 8)
key = base64.b32decode(secret)
counter = int(time.time()) // 30
digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
offset = digest[-1] & 0x0f
value = (struct.unpack('>I', digest[offset:offset+4])[0] & 0x7fffffff) % 1000000
print(str(value).zfill(6))
PY
)"
VERIFY="$("${CURL[@]}" -X POST "$API/api/v1/auth/mfa/verify" -H 'Content-Type: application/json' \
  -d "{\"challenge\":\"$CHALLENGE2\",\"code\":\"$CODE2\"}")"
if [ -n "$(echo "$VERIFY" | jqv '["access_token"]')" ]; then
  pass "the right code issues a session token"
else
  fail "the right code issues a session token" "$VERIFY"
fi

# --- the cleanup -----------------------------------------------------------
docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
  "DELETE FROM users WHERE username='$USER';" >/dev/null 2>&1 || true

printf '\n===================================================\n'
printf '  %d passed, %d failed\n' "$PASS" "$FAIL"
printf '===================================================\n'
[ "$FAIL" -eq 0 ]
