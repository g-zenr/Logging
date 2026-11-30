#!/usr/bin/env sh
# Run Go toolchain commands inside a container.
# Rationale: the host has a Windows Application Control (WDAC) policy that blocks
# executing unsigned, freshly-built Go binaries. Running the toolchain in a
# pinned golang container is the supported, reproducible workaround.
# Usage: scripts/go.sh test ./...   |   scripts/go.sh build ./...
set -e
IMAGE="${GO_IMAGE:-golang:1.27-alpine}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
case "$REPO" in
  [A-Za-z]:*) REPO="/$(echo "$REPO" | sed 's#\\#/#g; s#:##; s#^/##')" ;;
esac
exec docker run --rm \
  -v "${REPO}:/app" \
  -w /app \
  -e GOFLAGS=-mod=mod \
  -e GOCACHE=/tmp/gocache \
  -e GOTMPDIR=/tmp \
  "$IMAGE" sh -c "go $*"
