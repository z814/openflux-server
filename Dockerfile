# syntax=docker/dockerfile:1
# OpenFlux (openflux) — one image, two roles:
#   client    — SOCKS5 proxy, no special privileges
#   exit-node — raw sockets + RST-drop, needs NET_RAW/NET_ADMIN (see compose)
# Role is selected at runtime by the entrypoint from ROLE=client|exit-node.
#
# The binary is cmd/openflux-node, not the repo-root main.go: only the former has the
# flags a managed node needs (--managed/--control-url/--node-token/--exit-proxy), and it
# is the one that runs hundreds of keys from the controlplane. The root binary is the
# desktop client/exit tool with a different flag set (--role, --inbound, --mode l3|l4).

FROM golang:1.26-alpine AS build
WORKDIR /src

# Cache module downloads across builds.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/openflux ./cmd/openflux-node

FROM alpine:3.22
# ca-certificates: all transports are TLS (wss/https) to Yandex/MAX endpoints.
# iptables: the exit node must drop kernel RSTs inside its network namespace.
RUN apk add --no-cache ca-certificates iptables

COPY --from=build /out/openflux /usr/local/bin/openflux
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/openflux

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
