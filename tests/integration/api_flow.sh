#!/usr/bin/env bash
# Full API integration test for Hormoz SSL, executed against the running
# Docker Compose deployment.
#
#   tests/integration/api_flow.sh
#
# Every check prints PASS or FAIL. The script exits non-zero if any check
# failed. Results are appended to tests/RESULTS.md.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

API="https://ca.hormoz-ssl.local:9443"
DOMAIN="ca.hormoz-ssl.local"
TEST_DOMAIN="acme-test.local"
RESULTS="$ROOT/tests/RESULTS.md"

PASS=0
FAIL=0
declare -a FAILURES=()

CURL=(curl -sk --resolve "${DOMAIN}:9443:127.0.0.1")

admin_password="$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)"
jwt_secret="$(grep '^HORMOZ_JWT_SECRET=' .env | cut -d= -f2-)"
say()  { printf '%s\n' "$*"; }
pass() { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); FAILURES+=("$1"); printf 'FAIL  %s\n     %s\n' "$1" "${2:-}"; }

# check <name> <expected> <actual>
check() {
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "expected '$2', got '$3'"; fi
}

# check_contains <name> <needle> <haystack>
check_contains() {
  case "$3" in
    *"$2"*) pass "$1" ;;
    *) fail "$1" "expected to contain '$2', got '${3:0:200}'" ;;
  esac
}

# check_not_contains <name> <needle> <haystack>
check_not_contains() {
  case "$3" in
    *"$2"*) fail "$1" "must NOT contain '$2'" ;;
    *) pass "$1" ;;
  esac
}

jqv() { python3 -c "import sys,json;d=json.load(sys.stdin);print(eval('d'+sys.argv[1]))" "$1" 2>/dev/null; }

login() {
  local user="$1" pass="$2"
  "${CURL[@]}" -X POST "$API/api/v1/auth/login" \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"$user\",\"password\":\"$pass\"}"
}

# login_token signs in and finishes the second factor when the account has
# one, so the suite works against an account with the one-time password
# enabled.
login_token() {
  local user="$1" pass="$2" response challenge token
  response="$(login "$user" "$pass")"
  challenge="$(echo "$response" | jqv '["challenge"]')"
  if [ -z "$challenge" ]; then
    echo "$response" | jqv '["access_token"]'
    return
  fi
  # The secret is sealed in the database, so the code is computed with the
  # helper that opens it with the keyring.
  local code
  code="$(docker compose exec -T api hz-unseal "$(docker compose exec -T postgres psql -U hormoz -d hormoz_ssl -t -A -c \
    "SELECT totp_secret FROM users WHERE username='$user';" | tr -d '\r\n ')" 2>/dev/null \
    | python3 "$ROOT/tests/integration/totp.py")"
  token="$("${CURL[@]}" -X POST "$API/api/v1/auth/mfa/verify" \
    -H 'Content-Type: application/json' \
    -d "{\"challenge\":\"$challenge\",\"code\":\"$code\"}" | jqv '["access_token"]')"
  echo "$token"
}

# ---------------------------------------------------------------- 1. login
say "=== 1. Authentication ==="
ADMIN_TOKEN="$(login_token admin "$admin_password")"
if [ -n "$ADMIN_TOKEN" ]; then pass "admin login returns a token"; else fail "admin login returns a token" "no token"; fi

# The session token must be signed with the secret that is configured for the
# deployment: a token that verifies against a default or another secret would
# mean the server signs with something other than HORMOZ_JWT_SECRET.
TOKEN_SIGNED="$(printf '%s' "$ADMIN_TOKEN" | python3 -c '
import base64, hashlib, hmac, json, sys
token = sys.stdin.read().strip()
secret = sys.argv[1].encode()
parts = token.split(".")
if len(parts) != 3:
    print("malformed"); raise SystemExit
def b64(b): return base64.urlsafe_b64decode(b + "=" * (-len(b) % 4))
signing_input = (parts[0] + "." + parts[1]).encode()
expected = hmac.new(secret, signing_input, hashlib.sha256).digest()
print("ok" if hmac.compare_digest(expected, b64(parts[2])) else "bad")
' "$jwt_secret")"
check "the session token is signed with the configured secret" "ok" "$TOKEN_SIGNED"

WRONG="$(login admin "definitely-not-the-password" | jqv '["error"]["code"]')"
check "wrong password is rejected" "invalid_credentials" "$WRONG"

# ---------------------------------------------------------------- 2. lockout
say ""
say "=== 2. Account lockout ==="
# Use a dedicated account so the admin is never locked out.
"${CURL[@]}" -X POST "$API/api/v1/users" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"locktest\",\"email\":\"lock@test.local\",\"password\":\"Lockout-Test-Password-1\",\"role\":\"viewer\"}" >/dev/null 2>&1

lockout_code=""
for i in 1 2 3 4 5 6; do
  lockout_code="$(login locktest "wrong-password-$i" | jqv '["error"]["code"]')"
done
check_contains "repeated wrong passwords lock the account" "account_locked" "$lockout_code"

LOCKED_OK="$(login locktest "Lockout-Test-Password-1" | jqv '["error"]["code"]')"
check_contains "locked account refuses the correct password" "account_locked" "$LOCKED_OK"

# ---------------------------------------------------------------- 3. RBAC
say ""
say "=== 3. Role based access control ==="
"${CURL[@]}" -X POST "$API/api/v1/users" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"viewertest\",\"email\":\"viewer@test.local\",\"password\":\"Viewer-Test-Password-1\",\"role\":\"viewer\"}" >/dev/null 2>&1
VIEWER_TOKEN="$(login viewertest "Viewer-Test-Password-1" | jqv '["access_token"]')"
if [ -n "$VIEWER_TOKEN" ]; then pass "viewer can sign in"; else fail "viewer can sign in" "no token"; fi

V_ISSUE="$(curl -sk --resolve "${DOMAIN}:9443:127.0.0.1" -X POST "$API/api/v1/certificates" \
  -H "Authorization: Bearer $VIEWER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"domains":["viewer-denied.local"]}' | jqv '["error"]["code"]')"
check "viewer cannot issue a certificate" "forbidden" "$V_ISSUE"

V_REVOKE="$(curl -sk --resolve "${DOMAIN}:9443:127.0.0.1" -X POST "$API/api/v1/certificates/1/revoke" \
  -H "Authorization: Bearer $VIEWER_TOKEN" -H 'Content-Type: application/json' -d '{}' | jqv '["error"]["code"]')"
check "viewer cannot revoke a certificate" "forbidden" "$V_REVOKE"

V_READ="$(curl -sk --resolve "${DOMAIN}:9443:127.0.0.1" "$API/api/v1/certificates?limit=1" \
  -H "Authorization: Bearer $VIEWER_TOKEN" | jqv '["total"]')"
if [ -n "$V_READ" ]; then pass "viewer can read certificates"; else fail "viewer can read certificates" "no total"; fi

# ---------------------------------------------------------------- 4. unauthenticated
say ""
say "=== 4. Unauthenticated access ==="
U_ISSUE="$("${CURL[@]}" -X POST "$API/api/v1/certificates" -H 'Content-Type: application/json' \
  -d '{"domains":["nope.local"]}' | jqv '["error"]["code"]')"
check "unauthenticated issuance is refused" "unauthorized" "$U_ISSUE"

U_LIST="$("${CURL[@]}" "$API/api/v1/certificates" | jqv '["error"]["code"]')"
check "unauthenticated certificate list is refused" "unauthorized" "$U_LIST"

# ---------------------------------------------------------------- 5. domains
say ""
say "=== 5. Domains ==="
# The test runs more than once, so the domain of the run before it is
# removed first. Without that the second run fails, because the name is
# already there.
OLD_DOMAIN_ID="$("${CURL[@]}" "$API/api/v1/domains" -H "Authorization: Bearer $ADMIN_TOKEN" | python3 -c "
import sys, json
data = json.load(sys.stdin)
for item in data.get('items', []):
    if item.get('name') == '$TEST_DOMAIN':
        print(item['id'])
        break
" 2>/dev/null)"
if [ -n "$OLD_DOMAIN_ID" ]; then
  "${CURL[@]}" -X DELETE "$API/api/v1/domains/$OLD_DOMAIN_ID" \
    -H "Authorization: Bearer $ADMIN_TOKEN" >/dev/null 2>&1 || true
fi

DOMAIN_ID="$("${CURL[@]}" -X POST "$API/api/v1/domains" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"$TEST_DOMAIN\",\"verification\":\"http01\",\"auto_renew\":true,\"renew_before_days\":30}" \
  | jqv '["id"]')"
if [ -n "$DOMAIN_ID" ]; then pass "domain is registered"; else fail "domain is registered" "no id"; fi

D_DUP="$("${CURL[@]}" -X POST "$API/api/v1/domains" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d "{\"name\":\"$TEST_DOMAIN\"}" | jqv '["error"]["code"]')"
check "duplicate domain is rejected" "domain_exists" "$D_DUP"

D_BAD="$("${CURL[@]}" -X POST "$API/api/v1/domains" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"not a domain!"}' | jqv '["error"]["code"]')"
check "invalid domain is rejected" "invalid_domain" "$D_BAD"

# ---------------------------------------------------------------- 6. issuance
say ""
say "=== 6. Certificate issuance ==="
ISSUE_JSON="$("${CURL[@]}" -X POST "$API/api/v1/certificates" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d "{\"domains\":[\"$TEST_DOMAIN\"]}")"
CERT_ID="$(printf '%s' "$ISSUE_JSON" | jqv '["certificate"]["id"]')"
CERT_SANS="$(printf '%s' "$ISSUE_JSON" | jqv '["certificate"]["sans"]')"
CERT_ISSUER="$(printf '%s' "$ISSUE_JSON" | jqv '["certificate"]["issuer"]')"
CERT_NOT_AFTER="$(printf '%s' "$ISSUE_JSON" | jqv '["certificate"]["not_after"]')"
if [ -n "$CERT_ID" ]; then pass "certificate is issued (id $CERT_ID)"; else fail "certificate is issued" "$ISSUE_JSON"; fi

check "the SAN list matches the request exactly" "['$TEST_DOMAIN']" "$CERT_SANS"
check_contains "the issuer identifies Hormoz SSL" "Hormoz SSL" "$CERT_ISSUER"
check_not_contains "the issuer is not another CA" "Let's Encrypt" "$CERT_ISSUER"
check_not_contains "the issuer is not another CA" "Lets Encrypt" "$CERT_ISSUER"

# A certificate that is already expired when it is issued is useless and
# usually points at a broken clock or a wrong validity window.
NOT_AFTER_STATE="$(python3 -c '
import sys
from datetime import datetime, timezone
raw = sys.argv[1].strip().replace("Z", "+00:00")
try:
    expires = datetime.fromisoformat(raw)
except ValueError:
    print("unparsable"); raise SystemExit
if expires.tzinfo is None:
    expires = expires.replace(tzinfo=timezone.utc)
print("ok" if expires > datetime.now(timezone.utc) else "expired")
' "$CERT_NOT_AFTER")"
check "the issued certificate is valid when it leaves the CA" "ok" "$NOT_AFTER_STATE"

# the leaf must verify against the Root CA
printf '%s' "$ISSUE_JSON" > /tmp/hz_it_issue.json
python3 - <<'PY'
import json
d = json.load(open("/tmp/hz_it_issue.json"))
c = d.get("certificate", {})
open("/tmp/hz_it_leaf.pem", "w").write(c.get("certificate_pem", ""))
PY
VERIFY_OUT="$(openssl verify -CAfile ca/public/root_ca.crt -untrusted ca/public/intermediate_ca.crt /tmp/hz_it_leaf.pem 2>&1)"
check_contains "the issued certificate verifies against the Root CA" ": OK" "$VERIFY_OUT"

SAN_OUT="$(openssl x509 -in /tmp/hz_it_leaf.pem -noout -ext subjectAltName 2>&1)"
check_contains "the certificate carries the requested SAN" "DNS:$TEST_DOMAIN" "$SAN_OUT"

# ---------------------------------------------------------------- 7. secret leakage
say ""
say "=== 7. Secret handling ==="
LEAK_CHECK="$("${CURL[@]}" "$API/api/v1/certificates/$CERT_ID" -H "Authorization: Bearer $ADMIN_TOKEN")"
check_not_contains "the certificate detail never exposes a private key" "PRIVATE KEY" "$LEAK_CHECK"

ACCT_JSON="$("${CURL[@]}" "$API/api/v1/acme/accounts" -H "Authorization: Bearer $ADMIN_TOKEN")"
check_not_contains "the ACME account list never exposes a private key" "PRIVATE KEY" "$ACCT_JSON"
check_not_contains "the ACME account list never exposes the private scalar" '"d":' "$ACCT_JSON"

# The API must never return the stored key, so the sealing is verified
# directly in the database.
SEALED="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" \
  -t -c "SELECT count(*) FROM acme_accounts WHERE jwk->>'d' LIKE 'enc:%';")"
TOTAL_ACCOUNTS="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" \
  -t -c "SELECT count(*) FROM acme_accounts;")"
if [ "${SEALED// /}" = "${TOTAL_ACCOUNTS// /}" ] && [ "${SEALED// /}" != "0" ]; then
  pass "every stored ACME account key is sealed in the database"
else
  fail "every stored ACME account key is sealed in the database" \
       "$SEALED of $TOTAL_ACCOUNTS sealed"
fi

PLAINTEXT="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" \
  -t -c "SELECT count(*) FROM acme_accounts WHERE jwk->>'d' NOT LIKE 'enc:%';")"
check "no ACME account key is stored in plaintext" "0" "${PLAINTEXT// /}"

# ---------------------------------------------------------------- 8. renewal
say ""
say "=== 8. Renewal ==="
RENEW_JSON="$("${CURL[@]}" -X POST "$API/api/v1/certificates/$CERT_ID/renew" -H "Authorization: Bearer $ADMIN_TOKEN")"
RENEW_ID="$(printf '%s' "$RENEW_JSON" | jqv '["certificate"]["id"]')"
RENEW_SERIAL="$(printf '%s' "$RENEW_JSON" | jqv '["certificate"]["serial_number"]')"
OLD_SERIAL="$(printf '%s' "$ISSUE_JSON" | jqv '["certificate"]["serial_number"]')"
if [ -n "$RENEW_ID" ] && [ "$RENEW_ID" != "$CERT_ID" ]; then pass "renewal issues a new certificate"; else fail "renewal issues a new certificate" "$RENEW_JSON"; fi
if [ -n "$RENEW_SERIAL" ] && [ "$RENEW_SERIAL" != "$OLD_SERIAL" ]; then pass "the renewed certificate has a new serial"; else fail "the renewed certificate has a new serial" "$RENEW_SERIAL"; fi

OLD_STATUS="$("${CURL[@]}" "$API/api/v1/certificates/$CERT_ID" -H "Authorization: Bearer $ADMIN_TOKEN" | jqv '["status"]')"
check "the superseded certificate is marked revoked" "revoked" "$OLD_STATUS"

RENEW_VERIFY="$(printf '%s' "$RENEW_JSON" > /tmp/hz_it_renew.json; python3 - <<'PY'
import json
d = json.load(open("/tmp/hz_it_renew.json"))
c = d.get("certificate", {})
open("/tmp/hz_it_renew.pem", "w").write(c.get("certificate_pem", ""))
PY
openssl verify -CAfile ca/public/root_ca.crt -untrusted ca/public/intermediate_ca.crt /tmp/hz_it_renew.pem 2>&1)"
check_contains "the renewed certificate verifies against the Root CA" ": OK" "$RENEW_VERIFY"

# ---------------------------------------------------------------- 9. revocation
say ""
say "=== 9. Revocation ==="
REVOKE_JSON="$("${CURL[@]}" -X POST "$API/api/v1/certificates/$RENEW_ID/revoke" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"reason":1,"reason_text":"integration test"}')"
check_contains "revocation is confirmed by the CA" '"revoked_in_ca":true' "$REVOKE_JSON"

REV_STATUS="$("${CURL[@]}" "$API/api/v1/certificates/$RENEW_ID" -H "Authorization: Bearer $ADMIN_TOKEN" | jqv '["status"]')"
check "the certificate is marked revoked in the database" "revoked" "$REV_STATUS"

REV_AGAIN="$("${CURL[@]}" -X POST "$API/api/v1/certificates/$RENEW_ID/revoke" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' -d '{}' | jqv '["error"]["code"]')"
check "revoking twice is rejected" "already_revoked" "$REV_AGAIN"

# ---------------------------------------------------------------- 10. audit
say ""
say "=== 10. Audit log ==="
AUDIT="$("${CURL[@]}" "$API/api/v1/audit?limit=100" -H "Authorization: Bearer $ADMIN_TOKEN")"
check_contains "the audit log records the issuance" "certificate.issue" "$AUDIT"
check_contains "the audit log records the revocation" "certificate.revoke" "$AUDIT"
check_contains "the audit log records the renewal" "certificate.renew" "$AUDIT"
check_contains "the audit log records the denied attempt" "auth.denied" "$AUDIT"

# ---------------------------------------------------------------- 11. API keys
say ""
say "=== 11. API keys ==="
KEY_JSON="$("${CURL[@]}" -X POST "$API/api/v1/api-keys" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"integration-test","scopes":["certificates.read"]}')"
API_KEY="$(printf '%s' "$KEY_JSON" | jqv '["key"]')"
if [ -n "$API_KEY" ]; then pass "an API key is issued"; else fail "an API key is issued" "$KEY_JSON"; fi
check_contains "the API key has the hsk_ prefix" "hsk_" "$API_KEY"

KEY_LIST="$("${CURL[@]}" "$API/api/v1/api-keys" -H "Authorization: Bearer $ADMIN_TOKEN")"
check_not_contains "the API key list never shows the secret again" "$API_KEY" "$KEY_LIST"

KEY_READ="$(curl -sk --resolve "${DOMAIN}:9443:127.0.0.1" "$API/api/v1/certificates?limit=1" \
  -H "Authorization: Bearer $API_KEY" | jqv '["total"]')"
if [ -n "$KEY_READ" ]; then pass "the API key authenticates a request"; else fail "the API key authenticates a request" "no total"; fi

KEY_SCOPE="$(curl -sk --resolve "${DOMAIN}:9443:127.0.0.1" -X POST "$API/api/v1/certificates" \
  -H "Authorization: Bearer $API_KEY" -H 'Content-Type: application/json' \
  -d '{"domains":["key-denied.local"]}' | jqv '["error"]["code"]')"
check "the API key cannot exceed its scopes" "forbidden" "$KEY_SCOPE"

# ---------------------------------------------------------------- 12. cleanup
say ""
say "=== 12. The certificates of the ssh ==="
SSH_JSON="$("${CURL[@]}" -X POST "$API/api/v1/ssh/certificates" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"principal":"deploy@example.com","valid_hours":8}')"
SSH_CERT="$(printf '%s' "$SSH_JSON" | jqv '["certificate"]')"
SSH_PRIV="$(printf '%s' "$SSH_JSON" | jqv '["private_key"]')"
SSH_CA="$(printf '%s' "$SSH_JSON" | jqv '["ca_certificate"]')"
SSH_PRINCIPAL="$(printf '%s' "$SSH_JSON" | jqv '["principal"]')"
if [ -n "$SSH_CERT" ]; then pass "a certificate of the ssh is issued"; else fail "a certificate of the ssh is issued" "$SSH_JSON"; fi
check "the principal of the certificate of the ssh is the one that was asked for" "deploy@example.com" "$SSH_PRINCIPAL"
check_contains "the certificate of the ssh carries the type of a user certificate" "ssh-ed25519-cert-v01@openssh.com" "$SSH_CERT"
check_contains "the private key of the user comes in the open ssh form" "OPENSSH PRIVATE KEY" "$SSH_PRIV"
check_contains "the certificate of the authority comes with it" "ssh-ed25519" "$SSH_CA"

# the certificate of the ssh has to be readable by the tool of the ssh
printf '%s\n' "$SSH_CERT" > /tmp/hz_it_ssh.crt
printf '%s\n' "$SSH_PRIV" > /tmp/hz_it_ssh_key
chmod 600 /tmp/hz_it_ssh_key
SSH_KEYGEN="$(ssh-keygen -L -f /tmp/hz_it_ssh.crt 2>&1)"
check_contains "the tool of the ssh reads the certificate" "user certificate" "$SSH_KEYGEN"
check_contains "the tool of the ssh sees the principal" "deploy@example.com" "$SSH_KEYGEN"
SSH_PUB="$(ssh-keygen -y -f /tmp/hz_it_ssh_key 2>&1)"
check_contains "the private key of the user is readable" "ssh-ed25519" "$SSH_PUB"

say "=== 13. The external account binding ==="
EAB_JSON="$("${CURL[@]}" -X POST "$API/api/v1/eab/keys" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"integration-test"}')"
EAB_KID="$(printf '%s' "$EAB_JSON" | jqv '["kid"]')"
EAB_SECRET="$(printf '%s' "$EAB_JSON" | jqv '["secret"]')"
EAB_PROV="$(printf '%s' "$EAB_JSON" | jqv '["provisioner"]')"
if [ -n "$EAB_KID" ]; then pass "a binding is made"; else fail "a binding is made" "$EAB_JSON"; fi
check "the binding belongs to the provisioner that asks for it" "acme-eab" "$EAB_PROV"
if [ -n "$EAB_SECRET" ]; then pass "the secret of the binding comes out once"; else fail "the secret of the binding comes out once" "$EAB_JSON"; fi

EAB_LIST="$("${CURL[@]}" -X GET "$API/api/v1/eab/keys" -H "Authorization: Bearer $ADMIN_TOKEN")"
check_contains "the binding is in the list" "$EAB_KID" "$EAB_LIST"
check_not_contains "the secret of the binding never comes out again" "$EAB_SECRET" "$EAB_LIST"

EAB_ID="$(printf '%s' "$EAB_JSON" | jqv '["id"]')"
"${CURL[@]}" -X DELETE "$API/api/v1/eab/keys/$EAB_ID" -H "Authorization: Bearer $ADMIN_TOKEN" >/dev/null
EAB_LIST2="$("${CURL[@]}" -X GET "$API/api/v1/eab/keys" -H "Authorization: Bearer $ADMIN_TOKEN")"
check_contains "the revoked binding stays in the list" "$EAB_KID" "$EAB_LIST2"

# a viewer may not make a binding
VIEWER_EAB="$("${CURL[@]}" -X POST "$API/api/v1/eab/keys" \
  -H "Authorization: Bearer $VIEWER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"viewer"}' | jqv '["error"]["code"]')"
check "a viewer may not make a binding" "forbidden" "$VIEWER_EAB"

say "=== 14. The transparency log ==="
TL_JSON="$("${CURL[@]}" -X GET "$API/api/v1/transparency/log")"
TL_SIZE="$(printf '%s' "$TL_JSON" | jqv '["size"]')"
TL_ALG="$(printf '%s' "$TL_JSON" | jqv '["algorithm"]')"
if [ -n "$TL_SIZE" ] && [ "$TL_SIZE" != "0" ]; then pass "the log of transparency holds the certificates"; else fail "the log of transparency holds the certificates" "$TL_JSON"; fi
check "the hashes of the log are made with sha256" "sha256" "$TL_ALG"

say "=== 15. Cleanup ==="
"${CURL[@]}" -X DELETE "$API/api/v1/domains/$DOMAIN_ID" -H "Authorization: Bearer $ADMIN_TOKEN" >/dev/null 2>&1
"${CURL[@]}" -X DELETE "$API/api/v1/users/locktest" -H "Authorization: Bearer $ADMIN_TOKEN" >/dev/null 2>&1
"${CURL[@]}" -X DELETE "$API/api/v1/users/viewertest" -H "Authorization: Bearer $ADMIN_TOKEN" >/dev/null 2>&1
say "cleanup done"

# ---------------------------------------------------------------- report
say ""
say "==================================================="
say "  $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then
  say "  failed checks:"
  for f in "${FAILURES[@]}"; do say "    - $f"; done
fi
say "==================================================="

mkdir -p "$(dirname "$RESULTS")"
{
  echo ""
  echo "## API integration test  -  $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo ""
  echo "Command: \`tests/integration/api_flow.sh\`"
  echo ""
  echo "**$PASS passed, $FAIL failed**"
  echo ""
  if [ "$FAIL" -gt 0 ]; then
    echo "Failed checks:"
    echo ""
    for f in "${FAILURES[@]}"; do echo "- $f"; done
    echo ""
  fi
} >> "$RESULTS"

[ "$FAIL" -eq 0 ]
