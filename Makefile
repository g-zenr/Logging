GO_IMAGE ?= golang:1.27-alpine
PG_CONTAINER ?= logging-pg-test

.PHONY: build vet test test-integration migrate-up lint clean

build:
	scripts/go.sh build ./...

vet:
	scripts/go.sh vet ./...

test:
	scripts/go.sh test ./internal/... ./tests/...

test-race:
	docker run --rm -v "$(CURDIR):/app" -w /app -e GOFLAGS=-mod=mod -e GOCACHE=/tmp/gocache -e GOTMPDIR=/tmp -e CGO_ENABLED=1 $(GO_IMAGE) sh -c "apk add --no-cache gcc musl-dev >/dev/null 2>&1 && go test -race ./internal/..."

test-integration: migrate-up
	docker run --rm -v "$(CURDIR):/app" -w /app --network host -e GOFLAGS=-mod=mod -e GOCACHE=/tmp/gocache -e GOTMPDIR=/tmp -e DATABASE_URL="postgres://postgres:test@localhost:55433/logging?sslmode=disable" -e APP_ENV=development $(GO_IMAGE) sh -c "go test -count=1 ./tests/..."

migrate-up:
	scripts/test-db.sh

lint:
	scripts/go.sh vet ./...
	scripts/go.sh fmt ./...

clean:
	rm -rf bin/ data/ tmp/
