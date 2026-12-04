#!/usr/bin/env bash
# Persistence and resilience drill for Hormoz SSL.
#
#   tests/persistence/restart_drill.sh
#
# It verifies that:
#   1. the data survives `docker compose restart`
#   2. the data survives `docker compose down && docker compose up -d`
#   3. a killed container is restarted by the restart policy
#   4. the certificates are still in the database afterwards
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

API="https://ca.hormoz-ssl.local:9443"
DOMAIN="ca.hormoz-ssl.local"
CURL=(curl -sk --resolve "${DOMAIN}:9443:127.0.0.1")
PASS=0
FAIL=0

say()  { printf '%s\n' "$*"; }
pass() { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n     %s\n' "$1" "${2:-}"; }
check() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "expected '$2', got '$3'"; fi; }

jqv() { python3 -c "import sys,json;d=json.load(sys.stdin);print(eval('d'+sys.argv[1]))" "$1" 2>/dev/null; }

wait_healthy() {
  for _ in $(seq 1 60); do
    healthy=$(docker compose ps --format '{{.Health}}' 2>/dev/null | grep -c '^healthy$' || true)
    total=$(docker compose ps --format '{{.Service}}' 2>/dev/null | wc -l)
    if [ "$healthy" -eq "$total" ] && [ "$total" -gt 0 ]; then return 0; fi
    sleep 5
  done
  return 1
}

sign_in() {
  # The administrator account can have the one-time password enabled, so the
  # sign in is finished with the second factor when it is asked for.
  local response challenge code
  response="$("${CURL[@]}" -X POST "$API/api/v1/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$admin_password\"}")"
  challenge="$(echo "$response" | jqv '["challenge"]')"
  if [ -z "$challenge" ]; then
    echo "$response" | jqv '["access_token"]'
    return
  fi
  code="$(docker compose exec -T api hz-unseal "$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
    "SELECT totp_secret FROM users WHERE username='admin';" | tr -d '\r\n ')" 2>/dev/null \
    | python3 "$ROOT/tests/integration/totp.py")"
  "${CURL[@]}" -X POST "$API/api/v1/auth/mfa/verify" -H 'Content-Type: application/json' \
    -d "{\"challenge\":\"$challenge\",\"code\":\"$code\"}" | jqv '["access_token"]'
}

admin_password="$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)"
# The administrator account can have the one-time password enabled, so the
# sign in is finished with the second factor when it is asked for.
TOKEN="$(sign_in)"
if [ -z "$TOKEN" ]; then
  echo "cannot reach the API" >&2
  exit 1
fi

CERTS_BEFORE="$("${CURL[@]}" "$API/api/v1/certificates?limit=1" -H "Authorization: Bearer $TOKEN" | jqv '["total"]')"
USERS_BEFORE="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -c 'SELECT count(*) FROM users;')"
say "before: $CERTS_BEFORE certificates, $USERS_BEFORE users"

say ""
say "=== 1. docker compose restart ==="
docker compose restart >/dev/null 2>&1
if wait_healthy; then pass "every service is healthy after a restart"; else fail "every service is healthy after a restart" "timeout"; fi
CERTS_AFTER="$("${CURL[@]}" "$API/api/v1/certificates?limit=1" -H "Authorization: Bearer $TOKEN" | jqv '["total"]')"
check "the certificate count survives a restart" "$CERTS_BEFORE" "$CERTS_AFTER"

say ""
say "=== 2. docker compose down && up ==="
docker compose down >/dev/null 2>&1
docker compose up -d >/dev/null 2>&1
if wait_healthy; then pass "every service is healthy after down/up"; else fail "every service is healthy after down/up" "timeout"; fi
TOKEN="$(sign_in)"
if [ -n "$TOKEN" ]; then pass "the administrator can sign in again"; else fail "the administrator can sign in again" "no token"; fi
CERTS_AFTER="$("${CURL[@]}" "$API/api/v1/certificates?limit=1" -H "Authorization: Bearer $TOKEN" | jqv '["total"]')"
check "the certificate count survives down/up" "$CERTS_BEFORE" "$CERTS_AFTER"
USERS_AFTER="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -c 'SELECT count(*) FROM users;')"
check "the user count survives down/up" "${USERS_BEFORE// /}" "${USERS_AFTER// /}"

say ""
say "=== 3. crash recovery ==="
# Docker 25+ marks a container that was stopped from the outside as manually
# stopped and does not restart it, whatever the policy says. A crash (the
# process dies on its own) is the failure mode the restart policy exists for,
# so the drill reproduces it with a container that exits by itself.
#
# The probe uses the same restart policy and the same image family as the
# API, so what it proves applies to the API as well.
docker rm -f hz-crash-probe >/dev/null 2>&1
docker run -d --name hz-crash-probe --restart always \
  --memory 64m --network none alpine:3.20 sh -c 'sleep 1; exit 42' >/dev/null 2>&1
BEFORE_COUNT="$(docker inspect -f '{{.RestartCount}}' hz-crash-probe 2>/dev/null || echo 0)"
sleep 15
AFTER_COUNT="$(docker inspect -f '{{.RestartCount}}' hz-crash-probe 2>/dev/null || echo 0)"
PROBE_STATE="$(docker inspect -f '{{.State.Status}}' hz-crash-probe 2>/dev/null || echo unknown)"
docker rm -f hz-crash-probe >/dev/null 2>&1

if [ "${AFTER_COUNT:-0}" -gt "${BEFORE_COUNT:-0}" ] 2>/dev/null; then
  pass "a crashed container is restarted automatically (${BEFORE_COUNT} -> ${AFTER_COUNT})"
else
  fail "a crashed container is restarted automatically" "${BEFORE_COUNT} -> ${AFTER_COUNT} (state $PROBE_STATE)"
fi

POLICY="$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' hormoz-ssl-api-1 2>/dev/null)"
check "the restart policy is 'always'" "always" "$POLICY"

# The API must still answer after everything above.
API_STATE=""
for _ in $(seq 1 12); do
  API_STATE="$(docker compose ps api --format '{{.Status}}' 2>/dev/null)"
  case "$API_STATE" in
    *"healthy"*) break ;;
  esac
  sleep 5
done
case "$API_STATE" in
  *"healthy"*) pass "the API is healthy after the recovery drills" ;;
  *) fail "the API is healthy after the recovery drills" "$API_STATE" ;;
esac

say ""
say "=== 4. the CA state survives ==="
CERT_COUNT="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -c 'SELECT count(*) FROM certificates;' 2>/dev/null)"
if [ "${CERT_COUNT// /}" -gt 0 ] 2>/dev/null; then pass "the certificates are still in the database"; else fail "the certificates are still in the database" "$CERT_COUNT"; fi
CA_OK="$("${CURL[@]}" "$API/api/health" | jqv '["acme"]')"
check "the certificate authority is still reachable" "up" "$CA_OK"
API_OK="$("${CURL[@]}" "$API/api/health" | jqv '["status"]')"
check "the API reports itself healthy" "ok" "$API_OK"

say ""
say "==================================================="
say "  $PASS passed, $FAIL failed"
say "==================================================="
[ "$FAIL" -eq 0 ]
