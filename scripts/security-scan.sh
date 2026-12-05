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
cd "$ROOT" || exit 1

FAILED=0

# --- Go ---
echo ""
echo "=== go vet ==="
if docker run --rm -v "$ROOT/backend:/src" -w /src \
  -v "$ROOT/.cache/gomod:/go/pkg/mod" -v "$ROOT/.cache/gobuild:/root/.cache/go-build" \
  -e GOFLAGS=-mod=mod -e GOPROXY=https://proxy.golang.org,direct -e GOCACHE=/root/.cache/go-build \
  golang:1.27.4-alpine sh -c 'go vet ./...'; then
  echo "OK   go vet"
else
  echo "FAIL go vet reported findings"
  FAILED=$((FAILED+1))
fi

echo ""
echo "=== govulncheck ==="
# The version of the scanner is pinned, so a scan always uses the same
# database and the same rules. A scan that cannot run is a failure, not a
# warning: a skipped scan is a silent pass.
if docker run --rm -v "$ROOT/backend:/src" -w /src \
  -v "$ROOT/.cache/gomod:/go/pkg/mod" -v "$ROOT/.cache/gobuild:/root/.cache/go-build" \
  -e GOFLAGS=-mod=mod -e GOPROXY=https://proxy.golang.org,direct -e GOCACHE=/root/.cache/go-build \
  golang:1.27.4-alpine sh -c \
  'go install golang.org/x/vuln/cmd/govulncheck@v1.10.0 >/dev/null 2>&1 && \
   /go/bin/govulncheck ./... 2>&1 | tail -30'; then
  echo "OK   govulncheck"
else
  echo "FAIL govulncheck reported findings or could not run"
  FAILED=$((FAILED+1))
fi

# --- npm ---
echo ""
echo "=== npm audit ==="
if docker run --rm -v "$ROOT/frontend:/app" -w /app node:22-alpine sh -c \
  'npm ci --no-audit --no-fund >/dev/null 2>&1 && npm audit --audit-level=high'; then
  echo "OK   npm audit"
else
  echo "FAIL npm audit reported findings"
  FAILED=$((FAILED+1))
fi

# --- container images ---
echo ""
echo "=== trivy ==="
if command -v trivy >/dev/null 2>&1; then
  if trivy image --severity HIGH,CRITICAL --exit-code 1 hormoz-ssl-api:latest; then
    echo "OK   trivy (api)"
  else
    echo "FAIL trivy found HIGH/CRITICAL issues in the api image"
    FAILED=$((FAILED+1))
  fi
  if trivy image --severity HIGH,CRITICAL --exit-code 1 hormoz-ssl-frontend:latest; then
    echo "OK   trivy (frontend)"
  else
    echo "FAIL trivy found HIGH/CRITICAL issues in the frontend image"
    FAILED=$((FAILED+1))
  fi
else
  echo "WARN trivy is not installed; the images were not scanned"
  FAILED=$((FAILED+1))
fi

# --- configuration checks ---
echo ""
echo "=== configuration checks ==="
check() {
  local name="$1"; shift
  if "$@"; then echo "OK   $name"; else echo "FAIL $name"; FAILED=$((FAILED+1)); fi
}

check "no CA private key is mounted into the API container" \
  bash -c '! grep -A20 "^  api:" docker-compose.yml | grep -qE "intermediate_ca_key|root_ca_key"'
services_with_privileges="$(grep -c 'no-new-privileges:true' docker-compose.yml || true)"
services_total="$(grep -c '^  [a-z-]*:$' docker-compose.yml || true)"
check "every service declares no-new-privileges" \
  test "$services_with_privileges" -ge "$services_total"
env_mode="$(stat -c %a .env 2>/dev/null || echo missing)"
check "the .env file is not world readable" test "$env_mode" = "600"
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
