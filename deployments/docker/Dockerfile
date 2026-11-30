# syntax=docker/dockerfile:1
ARG GO_IMAGE=golang:1.27-alpine
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot
FROM ${GO_IMAGE} AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/api ./cmd/api && \
    CGO_ENABLED=0 go build -trimpath -o /out/worker ./cmd/worker && \
    CGO_ENABLED=0 go build -trimpath -o /out/migrate ./cmd/migrate && \
    CGO_ENABLED=0 go build -trimpath -o /out/admin ./cmd/admin

FROM ${RUNTIME_IMAGE}
WORKDIR /srv
COPY --from=build /out/api /srv/api
COPY --from=build /out/worker /srv/worker
COPY --from=build /out/migrate /srv/migrate
COPY --from=build /out/admin /srv/admin
COPY migrations /srv/migrations
USER nonroot:nonroot
EXPOSE 8081
ENTRYPOINT ["/srv/api"]
