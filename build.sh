#!/bin/bash
# Build script for Hormoz SSL - Local Single Binary
# This script builds the entire application into a single binary with embedded frontend

set -euo pipefail

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}Building Hormoz SSL - Local Single Binary${NC}"

# Get the script directory and project root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$SCRIPT_DIR"
BACKEND_DIR="$PROJECT_ROOT/backend"
FRONTEND_DIR="$PROJECT_ROOT/frontend"

# Check for Go
if ! command -v go &> /dev/null; then
    echo -e "${RED}Go is not installed. Please install Go 1.24+ first.${NC}"
    exit 1
fi

# Check for Node.js (for frontend build)
if ! command -v node &> /dev/null; then
    echo -e "${YELLOW}Node.js not found. Frontend will not be rebuilt.${NC}"
fi

# Build frontend if Node.js is available
if command -v node &> /dev/null && [ -d "$FRONTEND_DIR" ]; then
    echo -e "${GREEN}Building frontend...${NC}"
    cd "$FRONTEND_DIR"
    npm ci
    npm run build
    cd "$BACKEND_DIR"
fi

# Build the binary (frontend is embedded via go:embed in main.go)
echo -e "${GREEN}Building backend binary...${NC}"
cd "$BACKEND_DIR"
CGO_ENABLED=1 go build -ldflags="-s -w -X main.version=$(git describe --tags --always --dirty 2>/dev/null || echo 'dev')" -o "$PROJECT_ROOT/hormoz-ssl" ./cmd/hormoz-api

# Build admin CLI
go build -ldflags="-s -w" -o "$PROJECT_ROOT/hz-admin" ./cmd/hz-admin
go build -ldflags="-s -w" -o "$PROJECT_ROOT/hz-unseal" ./cmd/hz-unseal

echo -e "${GREEN}Build complete!${NC}"
echo -e "Binary: $PROJECT_ROOT/hormoz-ssl"
echo -e "Admin CLI: $PROJECT_ROOT/hz-admin"
echo -e "Unseal tool: $PROJECT_ROOT/hz-unseal"