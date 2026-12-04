#!/usr/bin/env bash
# =============================================================================
# Hormoz SSL - PHASE 3a: Initialize the OFFLINE Root CA.
#
# This script MUST be executed on an air-gapped / offline host. It:
#   1. creates an encrypted Root CA key + self-signed Root certificate
#   2. exports the artifacts required to bootstrap the ONLINE Intermediate CA
#   3. never writes the Root private key in plaintext
#
# The Root private key produced here is NEVER mounted into the online stack.
# =============================================================================
set -euo pipefail

CA_NAME="${CA_NAME:-Hormoz SSL Root CA}"
ROOT_PASS_FILE="${ROOT_PASS_FILE:-${PWD}/root.pass}"
OUT_DIR="${OUT_DIR:-$(cd "$(dirname "$0")/.." && pwd)/offline-root}"
DAYS="${ROOT_DAYS:-7300}"          # ~20 years
KEY_BITS="${KEY_BITS:-4096}"
HASH="${HASH:-sha384}"
STEP="${STEP:-step}"

log() { echo "[init-root] $*"; }

if [[ ! -f "${ROOT_PASS_FILE}" ]]; then
  log "generating root passphrase file ${ROOT_PASS_FILE}"
  umask 077
  openssl rand -base64 48 | tr -d '\n' > "${ROOT_PASS_FILE}"
  echo
fi
chmod 600 "${ROOT_PASS_FILE}"

mkdir -p "${OUT_DIR}"
chmod 700 "${OUT_DIR}"

if [[ -f "${OUT_DIR}/root_ca_key.pem" ]]; then
  log "root CA already exists in ${OUT_DIR} - refusing to overwrite"
  exit 1
fi

log "generating root CA private key (RSA ${KEY_BITS}, ${HASH})"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:"${KEY_BITS}" \
  -aes-256-cbc -pass "file:${ROOT_PASS_FILE}" -out "${OUT_DIR}/root_ca_key.pem" 2>/dev/null

log "generating root CA certificate (${DAYS} days, CA:TRUE, pathlen:1)"
openssl req -new -x509 -sha"${HASH#sha}" -days "${DAYS}" \
  -key "${OUT_DIR}/root_ca_key.pem" -passin "file:${ROOT_PASS_FILE}" \
  -subj "/O=Hormoz SSL/CN=${CA_NAME}" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out "${OUT_DIR}/root_ca_cert.pem"

chmod 600 "${OUT_DIR}/root_ca_key.pem"
chmod 644 "${OUT_DIR}/root_ca_cert.pem"

# The online intermediate is signed by the root using a CSR.
log "generating intermediate CSR + key (on the offline host, then transferred)"
# The online intermediate key must not share the offline root passphrase:
# leaking it from the online host would also decrypt the air-gapped root key.
INTERMEDIATE_PASS_FILE="${OUT_DIR}/intermediate.pass"
(umask 077; openssl rand -base64 48 > "$INTERMEDIATE_PASS_FILE")
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -aes-256-cbc -pass "file:${INTERMEDIATE_PASS_FILE}" -out "${OUT_DIR}/intermediate_ca_key.pem" 2>/dev/null
openssl req -new -key "${OUT_DIR}/intermediate_ca_key.pem" -passin "file:${INTERMEDIATE_PASS_FILE}" \
  -subj "/O=Hormoz SSL/CN=Hormoz SSL Intermediate CA" \
  -out "${OUT_DIR}/intermediate_ca.csr"
chmod 600 "${OUT_DIR}/intermediate_ca_key.pem"

log "signing intermediate certificate with the root CA"
cat > "${OUT_DIR}/intermediate_ext.cnf" <<'EXT'
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
extendedKeyUsage = critical,serverAuth,clientAuth
EXT
openssl x509 -req -in "${OUT_DIR}/intermediate_ca.csr" \
  -CA "${OUT_DIR}/root_ca_cert.pem" -CAkey "${OUT_DIR}/root_ca_key.pem" \
  -passin "file:${ROOT_PASS_FILE}" -CAcreateserial \
  -days "${INTERMEDIATE_DAYS:-1825}" -sha"${HASH#sha}" \
  -extfile "${OUT_DIR}/intermediate_ext.cnf" \
  -out "${OUT_DIR}/intermediate_ca_cert.pem" 2>/dev/null
chmod 644 "${OUT_DIR}/intermediate_ca_cert.pem"

# Bootstrap bundle = everything the ONLINE host needs (NO root private key).
mkdir -p "${OUT_DIR}/bootstrap"
cp "${OUT_DIR}/root_ca_cert.pem" "${OUT_DIR}/bootstrap/"
cp "${OUT_DIR}/intermediate_ca_cert.pem" "${OUT_DIR}/bootstrap/"
cp "${OUT_DIR}/intermediate_ca_key.pem" "${OUT_DIR}/bootstrap/"
cp "${OUT_DIR}/intermediate_ext.cnf" "${OUT_DIR}/bootstrap/"
chmod 600 "${OUT_DIR}/bootstrap/intermediate_ca_key.pem"

cat > "${OUT_DIR}/bootstrap/MANIFEST.txt" <<MANIFEST
Hormoz SSL - offline root CA bootstrap bundle
Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)

Root CA subject : $(openssl x509 -in "${OUT_DIR}/root_ca_cert.pem" -noout -subject | sed 's/subject=//')
Root CA cert    : root_ca_cert.pem
Root CA key     : NOT IN THIS BUNDLE (stays offline, encrypted)
Interm. cert    : intermediate_ca_cert.pem
Interm. key     : intermediate_ca_key.pem (encrypted, passphrase required)
Interm. ext     : intermediate_ext.cnf

The intermediate key has its own passphrase in intermediate.pass.
Never transfer the root passphrase (root.pass) off the offline host.
MANIFEST

log "DONE"
log "  root CA cert      : ${OUT_DIR}/root_ca_cert.pem"
log "  bootstrap bundle  : ${OUT_DIR}/bootstrap/"
log "  root key stays here, encrypted, mode 600."
