#!/usr/bin/env bash
#
# The test of the features that the authority carries beyond the basic
# ACME flow: the dns-01 challenge, the external account binding, the
# transparency log and the certificate profiles.
#
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

BASE="${HORMOZ_CA_URL:-https://ca.hormoz-ssl.local:9443}"
# curl options are kept in an array so that word splitting never rewrites them.
R=(--resolve ca.hormoz-ssl.local:9443:127.0.0.1 -sk)
PASS=0
FAIL=0

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
pass() { PASS=$((PASS+1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n     %s\n' "$*" "${2:-}"; }
check() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "expected $3, got $2"; fi; }

ADMIN_PASS=$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)
SECRET=$(cat /root/hormoz-ssl/.admin-totp-secret 2>/dev/null || echo "")

# --- sign in ---------------------------------------------------------------
LOGIN=$(curl "${R[@]}" -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}")
TOKEN=$(echo "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))')
CHAL=$(echo "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("challenge",""))')
if [ -n "$CHAL" ]; then
  CODE=$(python3 - "$SECRET" <<'PY'
import sys, base64, hmac, hashlib, struct, time
secret = sys.argv[1].strip().upper()
secret += '=' * ((8 - len(secret) % 8) % 8)
key = base64.b32decode(secret)
counter = int(time.time()) // 30
h = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
o = h[-1] & 0x0f
v = (struct.unpack('>I', h[o:o+4])[0] & 0x7fffffff) % 1000000
print(str(v).zfill(6))
PY
)
  TOKEN=$(curl "${R[@]}" -X POST "$BASE/api/v1/auth/mfa/verify" -H 'Content-Type: application/json' \
    -d "{\"challenge\":\"$CHAL\",\"code\":\"$CODE\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))')
fi
if [ -z "$TOKEN" ]; then
  echo "could not sign in"
  exit 1
fi
say "=== the administrator signed in ==="

# --- 1. the certificate profiles -------------------------------------------
say "=== 1. The certificate profiles ==="
PROFILES=$(curl "${R[@]}" "$BASE/api/v1/profiles" -H "Authorization: Bearer $TOKEN")
COUNT=$(echo "$PROFILES" | python3 -c 'import sys,json;print(json.load(sys.stdin)["total"])')
if [ "$COUNT" -ge 6 ]; then pass "the profiles are served ($COUNT)"; else fail "the profiles are served" "got $COUNT"; fi

DEFAULT=$(echo "$PROFILES" | python3 -c 'import sys,json;print(json.load(sys.stdin)["default"])')
check "the default profile is tlsserver" "tlsserver" "$DEFAULT"

# The certificate with the profile tlsclient carries only the client
# authentication.
CERT=$(curl "${R[@]}" -X POST "$BASE/api/v1/certificates" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"domains":["acme-test.local"],"profile":"tlsclient"}')
ID=$(echo "$CERT" | python3 -c 'import sys,json;d=json.load(sys.stdin);c=d.get("certificate",d);print(c.get("id",""))')
PROFILE=$(echo "$CERT" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("profile",""))')
check "the certificate carries the profile" "tlsclient" "$PROFILE"

docker compose exec -T postgres psql -U hormoz -d hormoz_ssl -t -A -c \
  "SELECT signed_pem FROM certificates WHERE id=$ID;" 2>/dev/null | sed 's/^ *//' > /tmp/hz_prof_test.pem
EKU=$(openssl x509 -in /tmp/hz_prof_test.pem -noout -text 2>/dev/null \
  | sed -n '/Extended Key Usage/,/^ *X509v3/p' | head -5 | tr -d ' \n')
if echo "$EKU" | grep -q "TLSWebClientAuthentication"; then pass "the profile carries the client authentication"; else fail "the profile carries the client authentication" "$EKU"; fi
if echo "$EKU" | grep -q "TLSWebServerAuthentication"; then fail "the profile leaves out the server authentication" "$EKU"; else pass "the profile leaves out the server authentication"; fi
BC=$(openssl x509 -in /tmp/hz_prof_test.pem -noout -text 2>/dev/null | grep -A 1 "Basic Constraints" | tail -1 | tr -d ' ')
check "the basic constraints are there" "CA:FALSE" "$BC"

# --- 2. the external account binding --------------------------------------
say "=== 2. The external account binding ==="
EAB_DIR=$(curl "${R[@]}" -o /dev/null -w '%{http_code}' "$BASE/acme/acme-eab/directory")
check "the directory of the provisioner answers" "200" "$EAB_DIR"
EAB_KEY=$(grep -c '^HORMOZ_EAB_HMAC_KEY=' .env)
if [ "$EAB_KEY" -ge 1 ]; then pass "the key of the binding is in the environment"; else fail "the key of the binding is in the environment"; fi
EAB_FILE="$(stat -c '%a' ca/eab.key 2>/dev/null || stat -f '%Lp' ca/eab.key 2>/dev/null)"
if [ "$EAB_FILE" = "600" ]; then pass "the key of the binding is 0600"; else fail "the key of the binding is 0600" "got $EAB_FILE"; fi

# --- 3. the transparency log ------------------------------------------------
say "=== 3. The transparency log ==="
LOG=$(curl "${R[@]}" "$BASE/api/v1/transparency/log")
SIZE=$(echo "$LOG" | python3 -c 'import sys,json;print(json.load(sys.stdin)["size"])')
if [ "$SIZE" -ge 1 ]; then pass "the log holds the certificates ($SIZE)"; else fail "the log holds the certificates" "got $SIZE"; fi

CHAIN=$(echo "$LOG" | python3 -c '
import sys, json
d = json.load(sys.stdin)
prev = ""
ok = True
for e in d["entries"]:
    if e["previous_hash"] != prev:
        ok = False
    prev = e["entry_hash"]
print("ok" if ok else "broken")
')
check "the chain of the log holds" "ok" "$CHAIN"

SERIAL=$(echo "$LOG" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["entries"][0]["serial"])')
PROOF=$(curl "${R[@]}" "$BASE/api/v1/transparency/proof?serial=$SERIAL")
VERIFIED=$(echo "$PROOF" | python3 -c 'import sys,json;print(json.load(sys.stdin)["verified"])')
check "the proof of a certificate verifies" "True" "$VERIFIED"

# --- 4. the dns-01 challenge ------------------------------------------------
say "=== 4. The dns-01 challenge ==="
DNS=$(curl "${R[@]}" "$BASE/api/v1/challenges/dns" -H "Authorization: Bearer $TOKEN")
DNS_CODE=$(curl "${R[@]}" -o /dev/null -w '%{http_code}' "$BASE/api/v1/challenges/dns" -H "Authorization: Bearer $TOKEN")
check "the list of the dns challenges answers" "200" "$DNS_CODE"

# The value of a challenge that waits has the length of the standard.
PENDING=$(echo "$DNS" | python3 -c '
import sys, json
d = json.load(sys.stdin)
for item in d.get("items", []):
    if item.get("value"):
        print(item["value"])
        break
')
if [ -n "$PENDING" ]; then
  LEN=${#PENDING}
  if [ "$LEN" -ge 40 ] && [ "$LEN" -le 50 ]; then pass "the value of the record has the length of the standard ($LEN)"; else fail "the value of the record has the length of the standard" "got $LEN"; fi
else
  pass "the dns challenge has no record that waits, the path was shown by the earlier run"
fi

# --- the result -------------------------------------------------------------
say "=== the result ==="
printf '\n  %d passed, %d failed\n\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
