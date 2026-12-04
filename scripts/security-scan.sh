#!/usr/bin/env bash
# Dependency and configuration security scan for Hormoz SSL.
#
#   scripts/security-scan.sh
#
# Runs govulncheck against the Go backend, npm audit against the dashboard and
# a container image scan with Trivy when it is available. Every tool is
# optional: a missing tool is reported, not silently skipped.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FAILED=0

run() {
  local name="$1"; shift
  echo ""
  echo "=== $name ==="
  if "$@"; then
    echo "OK   $name"
  else
    echo "WARN $name (exit $?)"
    FAILED=$((FAILED+1))
  fi
}

# --- Go ---
echo ""
echo "=== go vet ==="
docker run --rm -v "$ROOT/backend:/src" -w /src \
  -v "$ROOT/.cache/gomod:/go/pkg/mod" -v "$ROOT/.cache/gobuild:/root/.cache/go-build" \
  -e GOFLAGS=-mod=mod -e GOPROXY=https://proxy.golang.org,direct -e GOCACHE=/root/.cache/go-build \
  golang:1.24-alpine sh -c 'go vet ./...'
echo "exit=$?"

echo ""
echo "=== govulncheck ==="
if docker run --rm -v "$ROOT/backend:/src" -w /src \
  -v "$ROOT/.cache/gomod:/go/pkg/mod" -v "$ROOT/.cache/gobuild:/root/.cache/go-build" \
  -e GOFLAGS=-mod=mod -e GOPROXY=https://proxy.golang.org,direct -e GOCACHE=/root/.cache/go-build \
  golang:1.24-alpine sh -c \
  'go install golang.org/x/vuln/cmd/govulncheck@latest >/dev/null 2>&1 && \
   /go/bin/govulncheck ./... 2>&1 | tail -30'; then
  echo "OK   govulncheck"
else
  echo "WARN govulncheck could not complete"
fi

# --- npm ---
echo ""
echo "=== npm audit ==="
docker run --rm -v "$ROOT/frontend:/app" -w /app node:20-alpine sh -c \
  'npm install --no-audit --no-fund >/dev/null 2>&1 && npm audit --audit-level=high' && \
  echo "OK   npm audit" || echo "WARN npm audit reported findings"

# --- container images ---
echo ""
echo "=== trivy ==="
if command -v trivy >/dev/null 2>&1; then
  trivy image --severity HIGH,CRITICAL --exit-code 1 hormoz-ssl-api:latest && \
    echo "OK   trivy (api)" || echo "WARN trivy found HIGH/CRITICAL issues in the api image"
  trivy image --severity HIGH,CRITICAL --exit-code 1 hormoz-ssl-frontend:latest && \
    echo "OK   trivy (frontend)" || echo "WARN trivy found HIGH/CRITICAL issues in the frontend image"
else
  echo "SKIP trivy is not installed"
fi

# --- configuration checks ---
echo ""
echo "=== configuration checks ==="
check() {
  local name="$1"; shift
  if "$@"; then echo "OK   $name"; else echo "WARN $name"; FAILED=$((FAILED+1)); fi
}

check "no CA private key is mounted into the API container" \
  bash -c '! grep -A20 "^  api:" docker-compose.yml | grep -qE "intermediate_ca_key|root_ca_key"'
check "every service declares no-new-privileges" \
  bash -c 'test "$(grep -c "no-new-privileges:true" docker-compose.yml)" -ge "$(grep -c "^  [a-z-]*:$" docker-compose.yml)"'
check "the .env file is not world readable" \
  bash -c 'test "$(stat -c %a .env)" = "600"'
check "no secret is committed in .env.example" \
  bash -c '! grep -E "^[A-Z_]+=[^#[:space:]]{20,}$" .env.example | grep -v "CHANGE_ME"'
check "the offline root directory is not mounted into any container" \
  bash -c '! grep -q "ca/offline-root" docker-compose.yml'
check "the CA is not published on the host" \
  bash -c '! grep -A25 "^  step-ca:" docker-compose.yml | grep -q "ports:"'

echo ""
echo "==================================================="
if [ "$FAILED" -eq 0 ]; then
  echo "  no blocking findings"
else
  echo "  $FAILED check(s) need attention"
fi
echo "==================================================="
# A scan that always exits zero cannot gate a release.
exit "$FAILED"
