#!/usr/bin/env bash
# Initialise the online Hormoz SSL Intermediate CA with step-ca.
#
# The Root CA lives offline under ca/offline-root and never touches a running
# service. This script prepares a step-ca deployment that signs with the
# offline-issued Intermediate CA and exposes an ACME (RFC 8555) provisioner.
#
# Usage: ca/init-stepca.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"

INTERMEDIATE_DIR="$ROOT/ca/step-ca"
INTERMEDIATE_CERT="$ROOT/ca/certs/intermediate_ca.crt"
INTERMEDIATE_KEY="$ROOT/ca/certs/intermediate_ca_key"
INTERMEDIATE_PASS_FILE="$ROOT/ca/secrets/intermediate.pass"
ADMIN_PASS_FILE="$ROOT/ca/secrets/stepca.pass"

[ -f "$INTERMEDIATE_CERT" ] || { echo "missing $INTERMEDIATE_CERT" >&2; exit 1; }
[ -f "$INTERMEDIATE_KEY" ]  || { echo "missing $INTERMEDIATE_KEY" >&2; exit 1; }
[ -f "$INTERMEDIATE_PASS_FILE" ] || { echo "missing $INTERMEDIATE_PASS_FILE" >&2; exit 1; }
[ -f "$ADMIN_PASS_FILE" ] || { echo "missing $ADMIN_PASS_FILE" >&2; exit 1; }

mkdir -p "$INTERMEDIATE_DIR"/{certs,secrets/passwords,db}

if [ -f "$INTERMEDIATE_DIR/config/ca.json" ]; then
  echo "step-ca is already initialised in $INTERMEDIATE_DIR"
  exit 0
fi

cp "$INTERMEDIATE_KEY" "$INTERMEDIATE_DIR/secrets/Intermediate_key_encrypted.pem"
cp "$INTERMEDIATE_PASS_FILE" "$INTERMEDIATE_DIR/secrets/Intermediate_key_encrypted.pass"
cp "$INTERMEDIATE_CERT" "$INTERMEDIATE_DIR/certs/intermediate_ca.crt"
cp "$ROOT/ca/certs/root_ca.crt" "$INTERMEDIATE_DIR/certs/root_ca.crt"

# The admin provisioner password file lives at the default step-ca location.
cp "$ADMIN_PASS_FILE" "$INTERMEDIATE_DIR/secrets/passwords/passwd"

# step-ca runs as uid 1000 inside the container; the mount must be readable by it.
chown -R 1000:1000 "$INTERMEDIATE_DIR"
chmod 755 "$INTERMEDIATE_DIR" "$INTERMEDIATE_DIR/certs"
chmod 700 "$INTERMEDIATE_DIR/secrets" "$INTERMEDIATE_DIR/secrets/passwords"
chmod 600 "$INTERMEDIATE_DIR/secrets/Intermediate_key_encrypted.pass" "$INTERMEDIATE_DIR/secrets/passwords/passwd"
chmod 644 "$INTERMEDIATE_DIR/certs/"*.crt

# Paths inside the container (the host directory is mounted at /home/step).
docker run --rm \
  -v "$INTERMEDIATE_DIR:/home/step" \
  smallstep/step-ca:0.30.2 \
  step ca init --name "Hormoz SSL" \
    --dns "${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}" \
    --address ":9000" \
    --root /home/step/certs/intermediate_ca.crt \
    --key /home/step/secrets/Intermediate_key_encrypted.pem \
    --key-password-file /home/step/secrets/Intermediate_key_encrypted.pass \
    --provisioner admin \
    --provisioner-password-file /home/step/secrets/passwords/passwd \
    --acme \
    --no-db \
    --deployment-type standalone

chmod 700 "$INTERMEDIATE_DIR/config" 2>/dev/null || true
chmod 600 "$INTERMEDIATE_DIR/config/ca.json" 2>/dev/null || true
chown -R 1000:1000 "$INTERMEDIATE_DIR/config" 2>/dev/null || true

echo "step-ca initialised in $INTERMEDIATE_DIR"
