#!/usr/bin/env sh
# Apply local test migrations to a disposable Postgres container and run checks.
# Hosted Supabase is NEVER targeted. Requires: docker.
# Uses port 55433 (SSO uses 55432) and container logging-pg-test.
set -e
CONTAINER="${PG_CONTAINER:-logging-pg-test}"
IMAGE="${PG_IMAGE:-postgres:17}"
PORT="${PG_PORT:-55433}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" -e POSTGRES_PASSWORD=test -e POSTGRES_DB=logging \
  -p "$PORT:5432" "$IMAGE" >/dev/null

echo "waiting for postgres..."
i=0
until docker exec "$CONTAINER" pg_isready -U postgres >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 30 ] && { echo "postgres not ready"; exit 1; }
  sleep 1
done

echo "apply migrations via goose (dockerized go)"
GO_IMAGE="${GO_IMAGE:-golang:1.27-alpine}"
REPO_MOUNT="$REPO"
case "$REPO_MOUNT" in
  [A-Za-z]:*) REPO_MOUNT="/$(echo "$REPO_MOUNT" | sed 's#\\#/#g; s#:##; s#^/##')" ;;
esac
docker run --rm -v "${REPO_MOUNT}:/app" -w /app --network host \
  -e GOFLAGS=-mod=mod -e GOCACHE=/tmp/gocache -e GOTMPDIR=/tmp \
  -e DATABASE_URL="postgres://postgres:test@localhost:${PORT}/logging?sslmode=disable" \
  -e DATABASE_MIGRATION_URL="postgres://postgres:test@localhost:${PORT}/logging?sslmode=disable" \
  -e APP_ENV=development \
  "$GO_IMAGE" sh -c "go run ./cmd/migrate -command up"

echo "LOCAL DB MIGRATIONS APPLIED"
