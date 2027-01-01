# syntax=docker/dockerfile:1
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright the Karst contributors.

# Build from the repository root:
#   docker build -f deploy/images/karst-mcp.Dockerfile -t ghcr.io/karst-net/karst-mcp:dev .
#
# The read-only MCP connector (ADR-0083, server/cmd/karst-mcp). It is a
# client of karst-control's management API and holds no keys or data, so the
# image runs as an unprivileged user with nothing to persist.
#
# The image serves Streamable HTTP on 8090. It refuses to start on a
# non-loopback address without TLS: set KARST_MCP_TLS_CERT and
# KARST_MCP_TLS_KEY, or KARST_MCP_BEHIND_TLS_PROXY=true when a proxy
# terminates TLS in front. KARST_MCP_CONTROL_URL is required. Callers send
# their own Karst personal access token on every request; the image is given
# no token of its own.

# GOTOOLCHAIN=auto for the same reason as karst-control.Dockerfile.
FROM golang:1.26-bookworm AS build
ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN --mount=type=cache,target=/root/go/pkg/mod \
    go mod download
COPY server/ ./
ARG KARST_VERSION=development
ARG KARST_REVISION=unknown
# No cgo: unlike karst-control, the connector has no SQLite store.
RUN --mount=type=cache,target=/root/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-X github.com/netbirdio/netbird/management/internals/karst/buildinfo.Version=${KARST_VERSION} -X github.com/netbirdio/netbird/management/internals/karst/buildinfo.Revision=${KARST_REVISION}" -o /out/karst-mcp ./cmd/karst-mcp

FROM debian:bookworm-slim
ARG KARST_VERSION=development
ARG KARST_REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/karst-net/karst" \
      org.opencontainers.image.version="${KARST_VERSION}" \
      org.opencontainers.image.revision="${KARST_REVISION}"
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/karst-mcp /usr/local/bin/karst-mcp
ENV KARST_MCP_TRANSPORT=http \
    KARST_MCP_LISTEN=0.0.0.0:8090
USER 65532:65532
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/karst-mcp"]
