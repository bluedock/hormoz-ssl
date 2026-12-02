#!/usr/bin/env bash
# Run the ACME end-to-end probe inside the compose network.
#
#   tests/e2e/run_e2e.sh
#
# The probe needs to reach step-ca and the challenge responder, both of which
# live on the internal "hormoz-app" network, so it runs in a container that is
# attached to that network.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

NETWORK="hormoz-ssl_hormoz-app"
DOMAIN="${HORMOZ_TEST_DOMAIN:-acme-test.local}"

docker build -t hormoz-acme-probe tests/e2e >/dev/null

exec docker run --rm --network "$NETWORK" \
  -v "$ROOT/ca:/ca:ro" \
  -v hormoz-ssl_challenge-state:/state \
  hormoz-acme-probe \
  python3 /src/acme_e2e.py \
    --ca-url https://step-ca:9000 \
    --provisioner acme \
    --root /ca/public/root_ca.crt \
    --intermediate /ca/public/intermediate_ca.crt \
    --domain "$DOMAIN" \
    --external-responder \
    --state-file /state/challenges.json
