#!/usr/bin/env bash
# Create the online Hormoz SSL Intermediate CA with step-ca.
#
# The Root CA private key stays offline in ca/offline-root. It is mounted into a
# short-lived container for a single step-ca init run; the resulting online
# material (ca.json + intermediate key + chain) is what the step-ca service uses.
# The root key is never copied into the online directory.
#
# Usage: ca/init-intermediate.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"

OFFLINE="$ROOT/ca/offline-root"
ONLINE="$ROOT/ca/step-ca"
SECRETS="$ROOT/ca/secrets"

ROOT_CERT="$OFFLINE/root_ca_cert.pem"
ROOT_KEY="$OFFLINE/root_ca_key.pem"
ROOT_PASS="$OFFLINE/root.pass"

for f in "$ROOT_CERT" "$ROOT_KEY" "$ROOT_PASS"; do
  [ -f "$f" ] || { echo "missing $f" >&2; exit 1; }
done

if [ -f "$ONLINE/config/ca.json" ]; then
  echo "step-ca is already initialised in $ONLINE"
  exit 0
fi

# --- one-time offline container -------------------------------------------
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/certs" "$WORK/secrets" "$WORK/offline" "$WORK/db"

# The root material is kept outside $STEPPATH/certs so step-ca does not ask to
# overwrite it during init.
cp "$ROOT_CERT" "$WORK/offline/root_ca.crt"
cp "$ROOT_KEY"  "$WORK/offline/root_ca_key.pem"
cp "$ROOT_PASS" "$WORK/offline/root_ca_key_password"

# Password used to encrypt the new (online) intermediate key and the admin
# provisioner key.
CA_PASSWORD="$(openssl rand -base64 24 | tr -d '\n')"
printf '%s' "$CA_PASSWORD" > "$WORK/ca_password_src"
# The entrypoint writes the password to $STEPPATH/password and
# $STEPPATH/provisioner_password; keep a stable copy for the online directory.
printf '%s' "$CA_PASSWORD" > "$WORK/step_password"

# Generated passwords must never be readable by other local users while the
# init container runs.
chmod 700 "$WORK" "$WORK/certs" "$WORK/offline" "$WORK/secrets"
chmod 600 "$WORK/ca_password_src" "$WORK/step_password"
chmod 644 "$WORK/offline/root_ca.crt"
chmod 600 "$WORK/offline/root_ca_key.pem" "$WORK/offline/root_ca_key_password"
chown -R 1000:1000 "$WORK"

# The image entrypoint performs a fully non-interactive "step ca init" when the
# DOCKER_STEPCA_INIT_* variables are set. The CA server then starts; we stop it
# right after the configuration has been written.
# The value is interpolated into an inner shell command below.
case "${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}" in
  *[!A-Za-z0-9.-]*) echo "invalid HORMOZ_CA_DNS" >&2; exit 2 ;;
esac
printf 'y\n' > "$WORK/stdin"
set +e
timeout 90 script -qec "docker run --rm -i -t -v $WORK:/home/step \
  -e STEPPATH=/home/step \
  -e DOCKER_STEPCA_INIT_NAME='Hormoz SSL' \
  -e DOCKER_STEPCA_INIT_DNS_NAMES='${HORMOZ_CA_DNS:-ca.hormoz-ssl.local}' \
  -e DOCKER_STEPCA_INIT_ADDRESS=':9000' \
  -e DOCKER_STEPCA_INIT_ROOT_FILE=/home/step/offline/root_ca.crt \
  -e DOCKER_STEPCA_INIT_KEY_FILE=/home/step/offline/root_ca_key.pem \
  -e DOCKER_STEPCA_INIT_KEY_PASSWORD_FILE=/home/step/offline/root_ca_key_password \
  -e DOCKER_STEPCA_INIT_PASSWORD_FILE=/home/step/ca_password_src \
  -e DOCKER_STEPCA_INIT_ACME=true \
  -e DOCKER_STEPCA_INIT_DEPLOYMENT_TYPE=standalone \
  smallstep/step-ca:0.30.2" /dev/null < "$WORK/stdin" > "$WORK/init.log" 2>&1
set -e

if [ ! -f "$WORK/config/ca.json" ]; then
  echo "step-ca init failed:" >&2
  tail -30 "$WORK/init.log" >&2
  exit 1
fi

# --- assemble the online directory ----------------------------------------
mkdir -p "$ONLINE"/{certs,secrets/passwords,db,config}
cp "$WORK/certs/intermediate_ca.crt" "$ONLINE/certs/intermediate_ca.crt"
cp "$WORK/secrets/intermediate_ca_key" "$ONLINE/secrets/intermediate_ca_key"
cp "$WORK/step_password" "$ONLINE/secrets/passwords/passwd"
cp "$WORK/config/ca.json" "$ONLINE/config/ca.json"
cp "$ROOT_CERT" "$ONLINE/certs/root_ca.crt"
cp "$WORK/step_password" "$SECRETS/stepca-intermediate.pass"

chmod 700 "$ONLINE" "$ONLINE/secrets" "$ONLINE/secrets/passwords" "$ONLINE/config"
chmod 600 "$ONLINE/secrets/intermediate_ca_key" "$ONLINE/secrets/passwords/passwd" \
          "$ONLINE/config/ca.json" "$SECRETS/stepca-intermediate.pass"
chmod 644 "$ONLINE/certs/"*.crt
chown -R 1000:1000 "$ONLINE"

# Keep a copy of the online intermediate certificate for the repository.
cp "$ONLINE/certs/intermediate_ca.crt" "$ROOT/ca/certs/intermediate_ca.crt"

echo "online Intermediate CA created in $ONLINE"
echo "verify with: openssl verify -CAfile $ROOT/ca/certs/root_ca.crt $ONLINE/certs/intermediate_ca.crt"
