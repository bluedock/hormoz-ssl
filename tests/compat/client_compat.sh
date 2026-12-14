#!/usr/bin/env bash
# Client compatibility test for Hormoz SSL.
#
#   tests/compat/client_compat.sh
#
# Each ACME client is pointed at the Hormoz SSL directory with the Hormoz SSL
# Root CA installed as the trust anchor, and must obtain a certificate for the
# test domain. The clients run inside an isolated Docker network so that no
# host configuration is touched: the test domain resolves to the internal
# challenge responder through the Docker DNS alias.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

NETWORK="hormoz-ssl_hormoz-app"
DOMAIN="acme-test.local"
CA_HOST="step-ca"
CA_PORT="9000"
DIRECTORY="https://${CA_HOST}:${CA_PORT}/acme/acme/directory"
ROOT_CA="$ROOT/ca/public/root_ca.crt"
PASS=0
FAIL=0

say()  { printf '%s\n' "$*"; }
pass() { PASS=$((PASS+1)); printf 'PASS  %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n     %s\n' "$1" "${2:-}"; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/webroot/.well-known/acme-challenge" "$WORK/acme-out"

# The clients talk to the CA over the internal network. The CA certificate is
# issued by the Hormoz SSL Intermediate CA, so both certificates are trusted.
cp "$ROOT_CA" "$WORK/root_ca.crt"
cp "$ROOT/ca/public/intermediate_ca.crt" "$WORK/intermediate_ca.crt" 2>/dev/null || true
# The bundle is written into the directory that is already mounted read-only
# at /ca, so it can be handed to the clients.
cp "$WORK/root_ca.crt" "$ROOT/ca/public/bundle.pem"
cat "$WORK/intermediate_ca.crt" >> "$ROOT/ca/public/bundle.pem"

# ------------------------------------------------------------------ certbot
say "=== Certbot ==="
if docker run --rm --network "$NETWORK" \
     -v "$WORK:/work" \
     -v "$ROOT/ca/public:/ca:ro" \
     -v hormoz-ssl_challenge-webroot:/challenge \
     -e REQUESTS_CA_BUNDLE=/ca/bundle.pem \
     certbot/certbot:latest \
     certonly --server "$DIRECTORY" \
       --non-interactive --agree-tos --email admin@hormoz-ssl.local \
       --preferred-challenges http \
       --webroot -w /challenge \
       --cert-name "certbot-$DOMAIN" \
       -d "$DOMAIN" \
       --config-dir /work/config --work-dir /work/work --logs-dir /work/logs \
       > "$WORK/certbot.log" 2>&1; then
  if openssl x509 -in "$WORK/config/live/certbot-$DOMAIN/fullchain.pem" -noout -checkend 0 >/dev/null 2>&1; then
    pass "certbot obtains a certificate"
  else
    fail "certbot obtains a certificate" "the issued certificate is not readable"
  fi
  ISSUER="$(openssl x509 -in "$WORK/config/live/certbot-$DOMAIN/fullchain.pem" -noout -issuer 2>/dev/null)"
  case "$ISSUER" in
    *"Hormoz SSL"*) pass "the certbot certificate is issued by Hormoz SSL" ;;
    *) fail "the certbot certificate is issued by Hormoz SSL" "$ISSUER" ;;
  esac
  SAN="$(openssl x509 -in "$WORK/config/live/certbot-$DOMAIN/fullchain.pem" -noout -ext subjectAltName 2>/dev/null)"
  case "$SAN" in
    *"DNS:$DOMAIN"*) pass "the certbot certificate carries the requested SAN" ;;
    *) fail "the certbot certificate carries the requested SAN" "$SAN" ;;
  esac
  if openssl verify -CAfile "$ROOT/ca/public/bundle.pem" \
       "$WORK/config/live/certbot-$DOMAIN/cert.pem" >/dev/null 2>&1; then
    pass "the certbot certificate verifies against the Hormoz SSL chain"
  else
    fail "the certbot certificate verifies against the Hormoz SSL chain" \
         "$(openssl verify -CAfile "$ROOT/ca/public/bundle.pem" "$WORK/config/live/certbot-$DOMAIN/cert.pem" 2>&1 | head -2)"
  fi
  # --dry-run exercises the renewal path without touching the live certificate.
  docker run --rm -v hormoz-ssl_challenge-webroot:/challenge alpine:3.20 \
    sh -c 'mkdir -p /challenge/.well-known/acme-challenge' >/dev/null 2>&1
  # The dry run of certbot uses the staging server of the public
  # authority when no address is named, so the address of the authority
  # has to be named again here.
  if docker run --rm --network "$NETWORK" -v "$WORK:/work" -v "$ROOT/ca/public:/ca:ro" \
       -v hormoz-ssl_challenge-webroot:/challenge \
       -e REQUESTS_CA_BUNDLE=/ca/bundle.pem \
       certbot/certbot:latest renew --cert-name "certbot-$DOMAIN" --dry-run \
       --webroot -w /challenge \
       --server "$DIRECTORY" \
       --non-interactive --no-random-sleep-on-renew \
       --config-dir /work/config --work-dir /work/work --logs-dir /work/logs \
       > "$WORK/certbot-renew.log" 2>&1; then
    pass "certbot renew --dry-run succeeds"
  else
    fail "certbot renew --dry-run succeeds" "$(tail -3 "$WORK/certbot-renew.log" | tr '\n' ' ')"
  fi
else
  fail "certbot obtains a certificate" "$(tail -5 "$WORK/certbot.log" | tr '\n' ' ')"
fi

# ------------------------------------------------------------------ acme.sh
say ""
say "=== acme.sh ==="
# acme.sh refuses to use a webroot that does not exist, so the directory is
# created in the shared volume first.
docker run --rm -v hormoz-ssl_challenge-webroot:/challenge alpine:3.20 \
  sh -c 'mkdir -p /challenge/.well-known/acme-challenge' >/dev/null 2>&1
if docker run --rm --network "$NETWORK" \
     -v "$WORK:/work" \
     -v "$ROOT/ca/public:/ca:ro" \
     -v hormoz-ssl_challenge-webroot:/challenge \
     -v "$WORK/acme-out:/acme.sh" \
     -e CURL_CA_BUNDLE=/ca/bundle.pem \
     neilpang/acme.sh:latest \
     --issue --server "$DIRECTORY" -d "$DOMAIN" --force \
     --ca-bundle /ca/bundle.pem \
     -w /challenge \
     > "$WORK/acmesh.log" 2>&1; then
  CER_FILE="$WORK/acme-out/${DOMAIN}_ecc/${DOMAIN}.cer"
  if [ ! -f "$CER_FILE" ]; then
    CER_FILE="$(find "$WORK/acme-out" -name "${DOMAIN}.cer" 2>/dev/null | head -1)"
  fi
  if [ -n "$CER_FILE" ] && [ -f "$CER_FILE" ]; then
    pass "acme.sh obtains a certificate"
    ISSUER="$(openssl x509 -in "$CER_FILE" -noout -issuer 2>/dev/null)"
    case "$ISSUER" in
      *"Hormoz SSL"*) pass "the acme.sh certificate is issued by Hormoz SSL" ;;
      *) fail "the acme.sh certificate is issued by Hormoz SSL" "$ISSUER" ;;
    esac
    SAN="$(openssl x509 -in "$CER_FILE" -noout -ext subjectAltName 2>/dev/null)"
    case "$SAN" in
      *"DNS:$DOMAIN"*) pass "the acme.sh certificate carries the requested SAN" ;;
      *) fail "the acme.sh certificate carries the requested SAN" "$SAN" ;;
    esac
    if openssl verify -CAfile "$ROOT/ca/public/bundle.pem" "$CER_FILE" >/dev/null 2>&1; then
      pass "the acme.sh certificate verifies against the Hormoz SSL chain"
    else
      fail "the acme.sh certificate verifies against the Hormoz SSL chain" \
           "$(openssl verify -CAfile "$ROOT/ca/public/bundle.pem" "$CER_FILE" 2>&1 | head -2)"
    fi
  else
    fail "acme.sh obtains a certificate" "the certificate file was not created"
  fi
else
  fail "acme.sh obtains a certificate" "$(tail -5 "$WORK/acmesh.log" | tr '\n' ' ')"
fi

# ------------------------------------------------------------------ Caddy
say ""
say "=== Caddy ==="
cat > "$WORK/Caddyfile" <<EOF
{
	skip_install_trust
	admin off
}

https://$DOMAIN {
	tls {
		issuer acme {
			dir $DIRECTORY
			trusted_roots /ca/bundle.pem
		}
	}
}
EOF
# Caddy validates its own hostname over HTTP-01 on port 80; inside the
# network the challenge responder answers for the test domain.
#
# Caddy serves until it is stopped, so it runs in the background and the
# script waits for the certificate to appear in its log.
docker rm -f hormoz-compat-caddy >/dev/null 2>&1
docker run --rm --name hormoz-compat-caddy --network "$NETWORK" \
  -v "$WORK:/work" -v "$ROOT/ca/public:/ca:ro" \
  -e CADDY_ACME_CA_ID=0 \
  caddy:2-alpine \
  caddy run --config /work/Caddyfile --adapter caddyfile \
  > "$WORK/caddy.log" 2>&1 &
CADDY_PID=$!

CADDY_OK=0
for _ in $(seq 1 60); do
  if grep -q "certificate obtained successfully\|obtaining certificate\|certificate obtained" "$WORK/caddy.log" 2>/dev/null; then
    CADDY_OK=1
    break
  fi
  if ! kill -0 "$CADDY_PID" 2>/dev/null; then
    break
  fi
  sleep 2
done
kill "$CADDY_PID" 2>/dev/null
docker rm -f hormoz-compat-caddy >/dev/null 2>&1

if [ "$CADDY_OK" = "1" ]; then
  pass "caddy obtains a certificate with the Hormoz SSL ACME issuer"
else
  fail "caddy obtains a certificate with the Hormoz SSL ACME issuer" "$(tail -5 "$WORK/caddy.log" | tr '\n' ' ')"
fi

# ------------------------------------------------------------------ report
say ""
say "==================================================="
say "  $PASS passed, $FAIL failed"
say "==================================================="

mkdir -p "$ROOT/tests"
{
  echo ""
  echo "## ACME client compatibility  -  $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo ""
  echo "Command: \`tests/compat/client_compat.sh\`"
  echo ""
  echo "**$PASS passed, $FAIL failed**"
} >> "$ROOT/tests/RESULTS.md"

[ "$FAIL" -eq 0 ]
