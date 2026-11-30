#!/usr/bin/env sh
# Unified task runner (Windows/Git Bash + Docker). Commands mirror the master
# directive. Only implemented commands are documented; others report NOT_STARTED.
set -e
REPO="$(cd "$(dirname "$0")/.." && pwd)"
export MSYS_NO_PATHCONV=1
if command -v cygpath >/dev/null 2>&1; then REPO_WIN="$(cygpath -w "$REPO")"; else REPO_WIN="$REPO"; fi
GO_IMAGE="${GO_IMAGE:-golang:1.27-alpine}"

go_run() {
  docker run --rm -v "${REPO_WIN}:/app" -w /app \
    -e GOFLAGS=-mod=mod -e GOCACHE=/tmp/gocache -e GOTMPDIR=/tmp \
    ${CGO:+-e CGO_ENABLED=1} "$GO_IMAGE" sh -c "$1"
}

cmd="${1:-help}"
case "$cmd" in
  lint) go_run "go vet ./..." ;;
  test) go_run "go test ./internal/... ./sdk/... ./tests/integration/" ;;
  test-race) CGO=1 go_run "apk add --no-cache gcc musl-dev >/dev/null 2>&1 && go test -race ./internal/..." ;;
  test-db) "$REPO/scripts/test-db.sh" ;;
  test-smoke) go_run "go test -count=1 ./tests/smoke/ ./tests/isolation/ ./tests/telemetry/" ;;
  test-contract) npx --yes @apidevtools/swagger-cli validate "$REPO/api/openapi.yaml" ;;
  help|*) echo "commands: lint test test-race test-db test-smoke test-contract" ;;
esac
