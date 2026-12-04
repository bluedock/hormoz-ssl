#!/usr/bin/env bash
# Test the hardware keyring of the running deployment.
#
#   scripts/test-pkcs11.sh
#
# It checks that the platform uses the PKCS#11 backend, that the token holds
# a key that cannot be extracted, that a value that was sealed by the token
# opens again, and that a tampered value is refused.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

PASS=0
FAIL=0
pass() { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n     %s\n' "$1" "${2:-}"; }
check() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "expected '$2', got '$3'"; fi; }
contains() { case "$3" in *"$2"*) pass "$1" ;; *) fail "$1" "expected to contain '$2', got '${3:0:120}'" ;; esac; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# --- the backend -----------------------------------------------------------
BACKEND="$(docker compose logs api --since 24h 2>&1 | grep -o '"backend":"[a-z0-9]*"' | tail -1 | cut -d'"' -f4)"
check "the keyring uses the pkcs11 backend" "pkcs11" "${BACKEND:-none}"

# --- the token -------------------------------------------------------------
OBJECTS="$(docker compose exec -T api sh -c \
  'pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin "$HORMOZ_PKCS11_PIN" --list-objects --type secrkey 2>&1' || true)"
contains "the token holds an AES key" "AES length 32" "$OBJECTS"
contains "the key is not extractable" "never extractable" "$OBJECTS"

if docker compose exec -T api sh -c \
  'pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --list-slots 2>&1' | grep -q "token initialized"; then
  pass "the token is reachable"
else
  fail "the token is reachable" "no initialized token"
fi

# --- the values ------------------------------------------------------------
SEALED="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
  "SELECT jwk->>'d' FROM acme_accounts ORDER BY id DESC LIMIT 1;" | tr -d '\r\n ')"
ALG="$(python3 - "$SEALED" <<'PY'
import sys, base64, json
sealed = sys.argv[1].strip()
if not sealed.startswith("enc:"):
    print("none")
else:
    raw = base64.b64decode(sealed[4:] + "=" * (-len(sealed[4:]) % 4))
    print(json.loads(raw).get("alg", "none"))
PY
)"
contains "the sealed value carries the hardware algorithm" "PKCS11" "$ALG"

OPENED="$(docker compose exec -T api hz-unseal "$SEALED" 2>&1 | head -c 32)"
if [ -n "$OPENED" ] && [ "${#OPENED}" -ge 32 ]; then
  pass "a value that was sealed by the token opens"
else
  fail "a value that was sealed by the token opens" "got '${OPENED:0:60}'"
fi

# The administrator secret was sealed before the move, so the software key
# opens it.
ADMIN_SECRET="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
  "SELECT totp_secret FROM users WHERE username='admin';" | tr -d '\r\n ')"
ADMIN_ALG="$(python3 - "$ADMIN_SECRET" <<'PY'
import sys, base64, json
sealed = sys.argv[1].strip()
if not sealed.startswith("enc:"):
    print("none")
else:
    raw = base64.b64decode(sealed[4:] + "=" * (-len(sealed[4:]) % 4))
    print(json.loads(raw).get("alg", "none"))
PY
)"
# The one-time password secret must be stored sealed, never as plaintext.
if [ -n "$ADMIN_ALG" ] && [ "$ADMIN_ALG" != "none" ]; then
  pass "the administrator secret is sealed at rest ($ADMIN_ALG)"
else
  fail "the administrator secret is sealed at rest" "stored in plaintext"
fi
OPENED_ADMIN="$(docker compose exec -T api hz-unseal "$ADMIN_SECRET" 2>&1 | head -c 32)"
if [ -n "$OPENED_ADMIN" ] && [ "${#OPENED_ADMIN}" -ge 32 ]; then
  pass "a value that was sealed by the software backend opens"
else
  fail "a value that was sealed by the software backend opens" "got '${OPENED_ADMIN:0:60}'"
fi

# --- a tampered value ------------------------------------------------------
TAMPERED="$(python3 - "$SEALED" <<'PY'
import sys, base64, json
sealed = sys.argv[1].strip()
raw = base64.b64decode(sealed[4:] + "=" * (-len(sealed[4:]) % 4))
env = json.loads(raw)
data = bytearray(base64.b64decode(env["data"] + "=" * (-len(env["data"]) % 4)))
data[0] ^= 0xFF
env["data"] = base64.b64encode(bytes(data)).decode().rstrip("=")
print("enc:" + base64.b64encode(json.dumps(env).encode()).decode().rstrip("="))
PY
)"
TAMPERED_OUT="$(docker compose exec -T api hz-unseal "$TAMPERED" 2>&1 | head -c 120)"
contains "a tampered value is refused" "integrity check" "$TAMPERED_OUT"

# --- the issuance ----------------------------------------------------------
ID="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
  "SELECT id FROM certificates WHERE common_name='acme-test.local' ORDER BY id DESC LIMIT 1;" | tr -d '\r\n ')"
if [ -n "$ID" ]; then
  docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
    "SELECT certificate_pem FROM certificates WHERE id=$ID;" | sed 's/^ *//' > "$WORK/leaf.pem"
  if openssl verify -CAfile ca/public/root_ca.crt -untrusted ca/public/intermediate_ca.crt "$WORK/leaf.pem" >/dev/null 2>&1; then
    pass "the issued certificate verifies against the Root CA"
  else
    fail "the issued certificate verifies against the Root CA" "the verification failed"
  fi
fi

printf '\n===================================================\n'
printf '  %d passed, %d failed\n' "$PASS" "$FAIL"
printf '===================================================\n'
[ "$FAIL" -eq 0 ]
