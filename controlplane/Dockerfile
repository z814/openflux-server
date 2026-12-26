# syntax=docker/dockerfile:1
# The control plane: the Postgres-backed API that the panel and every exit node talk to.
# Build context is this directory - the Go module here is separate from the repo root, so
# `docker build -f controlplane/Dockerfile .` would pick up the wrong go.mod.
FROM golang:1.26-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/openflux-control ./cmd/controlplane

FROM alpine:3.22
# ca-certificates: nothing outbound is required today, but a TLS Postgres URL should work.
RUN apk add --no-cache ca-certificates

COPY --from=build /out/openflux-control /usr/local/bin/openflux-control

EXPOSE 8080
# Migrations run on startup, so the schema is always in step with the binary; config is env-only.
ENTRYPOINT ["/usr/local/bin/openflux-control"]
