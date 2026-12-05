#!/bin/sh
# Build the Hormoz SSL backend inside a Go container.
# Usage: scripts/gobuild.sh [go command...]
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/backend"
docker run --rm \
  -v "$ROOT/backend":/src \
  -v "$ROOT/.cache/gomod":/go/pkg/mod \
  -v "$ROOT/.cache/gobuild":/root/.cache/go-build \
  -w /src \
  -e GOFLAGS=-mod=mod \
  -e GOPROXY=https://proxy.golang.org,direct \
  -e GOCACHE=/root/.cache/go-build \
  -e GOMODCACHE=/go/pkg/mod \
  golang:1.27.4-alpine "$@"
