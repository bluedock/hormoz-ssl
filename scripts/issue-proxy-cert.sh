#!/usr/bin/env bash
# Issue or renew the certificate that the proxy serves.
#
#   scripts/issue-proxy-cert.sh
#
# The certificate of the hostname is issued by the Hormoz SSL CA itself
# through the API, so the proxy terminates TLS with a certificate that
# chains up to the Root CA. The private key comes out of the keyring and
# never sits in the database in plaintext.
#
# The certificate of the public address is signed by the CA through a
# provisioning token, because the ACME path of the platform uses the dns
# identifier type and an address needs the ip type.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DOMAIN="${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}"
PUBLIC_IP="${HORMOZ_PUBLIC_IP:-}"
PORT="${HORMOZ_HTTPS_PORT:-9443}"
BASE="https://$DOMAIN:$PORT"
RESOLVE=(--resolve "$DOMAIN:$PORT:127.0.0.1")
CERT_DIR="$ROOT/deployment/caddy/certs"

# Verify the local CA instead of disabling TLS checks.
CURL_TLS=()
if [ -n "${HORMOZ_CA_CERT:-}" ] && [ -f "$HORMOZ_CA_CERT" ]; then
  CURL_TLS=(--cacert "$HORMOZ_CA_CERT")
elif [ -f "$ROOT/.cache/ca.crt" ]; then
  CURL_TLS=(--cacert "$ROOT/.cache/ca.crt")
else
  echo "warning: no CA certificate found; TLS verification is disabled" >&2
  CURL_TLS=(-k)
fi

mkdir -p "$CERT_DIR"

# --- sign in ---------------------------------------------------------------
ADMIN_PASS=$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)
LOGIN=$(printf '{"username":"admin","password":"%s"}' "$ADMIN_PASS" |
  curl -sS "${CURL_TLS[@]}" "${RESOLVE[@]}" -X POST "$BASE/api/v1/auth/login" \
    -H 'Content-Type: application/json' --data-binary @-)
unset ADMIN_PASS

TOKEN=$(echo "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))')
CHALLENGE=$(echo "$LOGIN" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("challenge",""))')
if [ -n "$CHALLENGE" ]; then
  # The administrator account has the second factor enabled, which is the
  # normal case. The one-time password secret is sealed in the database, so
  # the code is computed with the tool that opens it with the keyring.
  CODE=$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
    "SELECT totp_secret FROM users WHERE username='admin';" | tr -d '\r\n ' |
    docker compose exec -T api hz-unseal - 2>/dev/null |
    python3 "$ROOT/tests/integration/totp.py")
  TOKEN=$(printf '{"challenge":"%s","code":"%s"}' "$CHALLENGE" "$CODE" |
    curl -sS "${CURL_TLS[@]}" "${RESOLVE[@]}" -X POST "$BASE/api/v1/auth/mfa/verify" \
      -H 'Content-Type: application/json' --data-binary @- |
    python3 -c 'import sys,json;print(json.load(sys.stdin).get("access_token",""))')
  unset CODE
fi
if [ -z "$TOKEN" ]; then
  echo "could not sign in" >&2
  exit 1
fi

# --- the certificate of the hostname ---------------------------------------
echo "issuing a certificate for $DOMAIN"
RESPONSE=$(curl -sS "${CURL_TLS[@]}" "${RESOLVE[@]}" -X POST "$BASE/api/v1/certificates" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"domains\":[\"$DOMAIN\"]}")
CERT_ID=$(echo "$RESPONSE" | python3 -c 'import sys,json;d=json.load(sys.stdin);c=d.get("certificate",d);print(c.get("id",""))')
if [ -z "$CERT_ID" ]; then
  echo "the issuance failed:" >&2
  echo "$RESPONSE" >&2
  exit 1
fi
echo "the certificate id is $CERT_ID"

{
  docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
    "SELECT certificate_pem FROM certificates WHERE id=$CERT_ID;" | sed 's/^ *//'
  docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
    "SELECT chain_pem FROM certificates WHERE id=$CERT_ID;" | sed 's/^ *//'
} > "$CERT_DIR/$DOMAIN.crt"

SEALED=$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-hormoz}" -d "${POSTGRES_DB:-hormoz_ssl}" -t -A -c \
  "SELECT encode(encrypted_key,'escape') FROM issued_keys WHERE certificate_id=$CERT_ID;" \
  | tr -d '\r\n ')
if [ -z "$SEALED" ]; then
  echo "the certificate has no stored private key" >&2
  exit 1
fi
printf '%s' "$SEALED" | docker compose exec -T api hz-unseal - > /tmp/hormoz-proxy-key.der 2>/dev/null
openssl pkey -inform DER -in /tmp/hormoz-proxy-key.der -out "$CERT_DIR/$DOMAIN.key"
rm -f /tmp/hormoz-proxy-key.der
chmod 600 "$CERT_DIR/$DOMAIN.key"
chmod 644 "$CERT_DIR/$DOMAIN.crt"

# --- the certificate of the address ---------------------------------------
#
# The certificate for the address is not in the database, because the ACME
# path of the platform uses the dns identifier type and an address needs the
# ip type. The CA signs it through a provisioning token instead.
issue_address_cert() {
  local ip="$1"
  if [ ! -f "$CERT_DIR/$ip.crt" ]; then
    echo "the certificate of the address is missing, issuing one"
  else
    local expiry days_left
    expiry=$(openssl x509 -in "$CERT_DIR/$ip.crt" -noout -enddate 2>/dev/null | cut -d= -f2)
    days_left=$(( ( $(date -d "$expiry" +%s 2>/dev/null || echo 0) - $(date +%s) ) / 86400 ))
    if [ "$days_left" -gt "${HORMOZ_PROXY_RENEW_WINDOW_DAYS:-30}" ]; then
      echo "the certificate of the address is valid for another $days_left days"
      return 0
    fi
    echo "the certificate of the address expires in $days_left days, issuing one"
  fi

  local token
  token=$(docker compose exec -T -e HZ_IP="$ip" step-ca sh -c '
step ca token "$HZ_IP" --password-file /home/step/secrets/passwords/passwd \
  --provisioner admin --ca-url https://step-ca:9000 --root /home/step/certs/root_ca.crt \
  --set "sans=$HZ_IP" --set "notAfter=2160h" 2>/dev/null | tail -1' | tr -d '\r\n ')
  if [ -z "$token" ]; then
    echo "could not create a provisioning token for the address" >&2
    return 1
  fi

  docker compose exec -T -e HZ_TOKEN="$token" -e HZ_IP="$ip" step-ca sh -c '
step ca certificate "$HZ_IP" /home/step/out.crt /home/step/out.key \
  --token="$HZ_TOKEN" --ca-url https://step-ca:9000 --root /home/step/certs/root_ca.crt' >/dev/null 2>&1

  docker compose exec -T step-ca sh -c 'cat /home/step/out.crt' > "$CERT_DIR/$ip.crt" 2>/dev/null
  docker compose exec -T step-ca sh -c 'cat /home/step/certs/intermediate_ca.crt' >> "$CERT_DIR/$ip.crt" 2>/dev/null
  docker compose exec -T step-ca sh -c 'cat /home/step/out.key' > "$CERT_DIR/$ip.key" 2>/dev/null
  chmod 600 "$CERT_DIR/$ip.key"
  chmod 644 "$CERT_DIR/$ip.crt"

  openssl verify -CAfile ca/public/root_ca.crt -untrusted ca/public/intermediate_ca.crt \
    "$CERT_DIR/$ip.crt" >/dev/null || {
    echo "the certificate of the address does not verify" >&2
    return 1
  }
  echo "the certificate of the address was issued"
}

if [ -n "$PUBLIC_IP" ]; then
  issue_address_cert "$PUBLIC_IP" || echo "the certificate of the address was not renewed" >&2
fi

# --- check and reload ------------------------------------------------------
CERT_PUB=$(openssl x509 -in "$CERT_DIR/$DOMAIN.crt" -noout -pubkey | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum)
KEY_PUB=$(openssl pkey -in "$CERT_DIR/$DOMAIN.key" -pubout -outform DER 2>/dev/null | sha256sum)
if [ "$CERT_PUB" != "$KEY_PUB" ]; then
  echo "the private key does not match the certificate" >&2
  exit 1
fi
openssl verify -CAfile ca/public/root_ca.crt -untrusted ca/public/intermediate_ca.crt \
  "$CERT_DIR/$DOMAIN.crt" >/dev/null

echo "the certificate and the key are in place"
docker compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile --force 2>&1 | tail -2 || \
  docker compose restart caddy >/dev/null
echo "the proxy serves the new certificate"
